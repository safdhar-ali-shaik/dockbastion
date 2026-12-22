import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from threading import RLock
from typing import Any, Iterator
from uuid import uuid4

from app.schemas.scans import MonitoringEvent, ScanRecord, VulnerabilityFinding
from app.services.vulnerability_data import finding_signature
from app.storage.legacy_json_store import LegacyJsonStore


class LocalStoreError(RuntimeError):
    pass


class SQLiteStore:
    def __init__(self, path: Path, retention_days: int = 30) -> None:
        if retention_days < 1:
            raise ValueError("retention_days must be at least one")
        self.path = path
        self.retention_days = retention_days
        self._lock = RLock()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock, self._connection() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS scans (
                    id TEXT PRIMARY KEY,
                    image_id TEXT NOT NULL,
                    source TEXT NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS scans_image_started
                    ON scans(image_id, started_at DESC);
                CREATE TABLE IF NOT EXISTS findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                    image_id TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS findings_scan
                    ON findings(scan_id);
                CREATE TABLE IF NOT EXISTS monitoring_events (
                    id TEXT PRIMARY KEY,
                    occurred_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS app_state (
                    key TEXT PRIMARY KEY,
                    payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS metadata (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            schema_version = connection.execute("PRAGMA user_version").fetchone()[0]
            if schema_version > 1:
                raise LocalStoreError(
                    f"Database schema version {schema_version} is newer than supported version 1."
                )
            connection.execute("PRAGMA user_version = 1")
            self._import_legacy_json(connection)
            self._prune_expired(connection)

    def read_state(self) -> dict[str, Any]:
        with self._lock, self._connection() as connection:
            scans = [
                json.loads(row["payload"])
                for row in connection.execute(
                    "SELECT payload FROM scans ORDER BY rowid"
                )
            ]
            findings = [
                json.loads(row["payload"])
                for row in connection.execute(
                    "SELECT payload FROM findings ORDER BY id"
                )
            ]
            events = [
                json.loads(row["payload"])
                for row in connection.execute(
                    "SELECT payload FROM monitoring_events ORDER BY rowid"
                )
            ]
            state_rows = {
                row["key"]: json.loads(row["payload"])
                for row in connection.execute(
                    "SELECT key, payload FROM app_state"
                )
            }
        return {
            "schema_version": 1,
            "scans": scans,
            "findings": findings,
            "monitoring_events": events,
            "monitoring_snapshot": state_rows.get(
                "monitoring_snapshot",
                {"initialized": False, "images": [], "last_checked_at": None},
            ),
            "settings": state_rows.get("settings", {}),
        }

    def write_state(self, state: dict[str, Any]) -> None:
        self._validate_state(state)
        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            self._write_state(connection, state)

    def save_scan_record(
        self,
        scan: dict[str, Any],
        findings: list[dict[str, Any]] | None = None,
    ) -> None:
        scan_record = ScanRecord.model_validate(scan).model_dump(mode="json")
        scan_id = scan_record["id"]
        finding_records: list[dict[str, Any]] | None = None
        if findings is not None:
            finding_records = []
            for finding in findings:
                record = VulnerabilityFinding.model_validate(finding)
                if record.scan_id != scan_id or record.image_id != scan_record["image_id"]:
                    raise LocalStoreError(
                        "Finding must belong to the scan and image being saved."
                    )
                finding_records.append(record.model_dump(mode="json"))

        with self._lock, self._connection() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                """
                SELECT id FROM scans
                WHERE image_id = ? AND source = ? AND status = 'completed' AND id != ?
                ORDER BY started_at DESC, id DESC
                LIMIT 1
                """,
                (scan_record["image_id"], scan_record["source"], scan_id),
            ).fetchone()
            previous_findings = (
                [
                    json.loads(row["payload"])
                    for row in connection.execute(
                        "SELECT payload FROM findings WHERE scan_id = ?",
                        (previous["id"],),
                    )
                ]
                if previous
                else []
            )
            connection.execute(
                """
                INSERT INTO scans (id, image_id, source, status, started_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    image_id = excluded.image_id,
                    source = excluded.source,
                    status = excluded.status,
                    started_at = excluded.started_at,
                    payload = excluded.payload
                """,
                (
                    scan_id,
                    scan_record["image_id"],
                    scan_record["source"],
                    scan_record["status"],
                    scan_record["started_at"],
                    json.dumps(scan_record, ensure_ascii=False),
                ),
            )
            if finding_records is not None:
                connection.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
                connection.executemany(
                    "INSERT INTO findings (scan_id, image_id, payload) VALUES (?, ?, ?)",
                    [
                        (
                            scan_id,
                            finding["image_id"],
                            json.dumps(finding, ensure_ascii=False),
                        )
                        for finding in finding_records
                    ],
                )

                if (
                    scan_record["status"] == "completed"
                    and previous
                    and self._finding_signatures(previous_findings)
                    != self._finding_signatures(finding_records)
                ):
                    old_signatures = self._finding_signatures(previous_findings)
                    new_signatures = self._finding_signatures(finding_records)
                    event = MonitoringEvent(
                        id=str(uuid4()),
                        event_type="findings_changed",
                        image_id=scan_record["image_id"],
                        image_tags=scan_record["image_tags"],
                        occurred_at=scan_record["finished_at"]
                        or datetime.now(timezone.utc),
                        message=(
                            "Successful rescan changed vulnerability findings "
                            f"({len(old_signatures)} to {len(new_signatures)})."
                        ),
                        previous_count=len(old_signatures),
                        current_count=len(new_signatures),
                        added_count=len(new_signatures - old_signatures),
                        removed_count=len(old_signatures - new_signatures),
                    )
                    self._insert_event(connection, event.model_dump(mode="json"))
            self._prune_expired(connection)

    def observe_images(self, images: list[dict[str, Any]]) -> dict[str, Any]:
        current_snapshot = {
            image["image_id"]: sorted(set(image["repo_tags"]))
            for image in images
        }
        checked_at = datetime.now(timezone.utc)
        with self._lock:
            state = self.read_state()
            previous_snapshot = state.get("monitoring_snapshot")
            if not isinstance(previous_snapshot, dict):
                previous_snapshot = {}
            previous_images = previous_snapshot.get("images", [])
            if not isinstance(previous_images, list):
                raise LocalStoreError("Stored monitoring snapshot is malformed.")
            previous = {
                item["image_id"]: sorted(set(item["repo_tags"]))
                for item in previous_images
                if isinstance(item, dict)
                and isinstance(item.get("image_id"), str)
                and isinstance(item.get("repo_tags"), list)
                and all(isinstance(tag, str) for tag in item["repo_tags"])
            }
            events: list[dict[str, Any]] = []

            if previous_snapshot.get("initialized") is True:
                for image_id, tags in current_snapshot.items():
                    old_tags = previous.get(image_id)
                    if old_tags is None:
                        event = MonitoringEvent(
                            id=str(uuid4()),
                            event_type="image_discovered",
                            image_id=image_id,
                            image_tags=tags,
                            occurred_at=checked_at,
                            message=(
                                "New local image discovered: "
                                f"{', '.join(tags) or 'untagged image'}."
                            ),
                        )
                        events.append(event.model_dump(mode="json"))
                    elif old_tags != tags:
                        event = MonitoringEvent(
                            id=str(uuid4()),
                            event_type="image_tags_changed",
                            image_id=image_id,
                            image_tags=tags,
                            occurred_at=checked_at,
                            message=(
                                f"Image tags changed from {', '.join(old_tags) or 'untagged'} "
                                f"to {', '.join(tags) or 'untagged'}."
                            ),
                        )
                        events.append(event.model_dump(mode="json"))

                for image_id, old_tags in previous.items():
                    if image_id not in current_snapshot:
                        event = MonitoringEvent(
                            id=str(uuid4()),
                            event_type="image_removed",
                            image_id=image_id,
                            image_tags=old_tags,
                            occurred_at=checked_at,
                            message=(
                                f"Local image removed: {', '.join(old_tags) or 'untagged image'}."
                            ),
                        )
                        events.append(event.model_dump(mode="json"))

            if events or previous_snapshot.get("initialized") is not True:
                state["monitoring_events"].extend(events)
                state["monitoring_events"] = state["monitoring_events"][-1000:]
                state["monitoring_snapshot"] = {
                    "initialized": True,
                    "images": [
                        {"image_id": image_id, "repo_tags": tags}
                        for image_id, tags in sorted(current_snapshot.items())
                    ],
                    "last_checked_at": checked_at.isoformat(),
                }
                self.write_state(state)
            return {
                "events": state["monitoring_events"],
                "images_monitored": len(current_snapshot),
                "last_checked_at": checked_at.isoformat(),
            }

    def recover_incomplete_scans(self) -> None:
        with self._lock:
            state = self.read_state()
            recovered = False
            finished_at = datetime.now(timezone.utc).isoformat()
            for scan in state["scans"]:
                if scan.get("status") in {"queued", "running"}:
                    scan.update(
                        {
                            "status": "failed",
                            "finished_at": finished_at,
                            "error": "Scan interrupted by application restart.",
                        }
                    )
                    recovered = True
            if recovered:
                self.write_state(state)

    def latest_scans_by_image(self) -> dict[str, dict[str, Any]]:
        latest: dict[str, dict[str, Any]] = {}
        for scan in self.read_state()["scans"]:
            image_id = scan.get("image_id")
            started_at = scan.get("started_at")
            if not isinstance(image_id, str) or not isinstance(started_at, str):
                raise LocalStoreError("Stored scan record is missing its image or date.")
            current = latest.get(image_id)
            if current is None or (
                started_at,
                str(scan.get("id", "")),
            ) > (
                current["started_at"],
                str(current.get("id", "")),
            ):
                latest[image_id] = scan
        return latest

    @staticmethod
    def _validate_state(state: dict[str, Any]) -> None:
        if not isinstance(state, dict) or state.get("schema_version") != 1:
            raise LocalStoreError("Unsupported local data format.")
        if any(
            not isinstance(state.get(key), list)
            for key in ("scans", "findings", "monitoring_events")
        ):
            raise LocalStoreError("Local scan data collections must be JSON arrays.")
        if not isinstance(state.get("settings", {}), dict):
            raise LocalStoreError("Local settings must be a JSON object.")
        if not isinstance(state.get("monitoring_snapshot", {}), dict):
            raise LocalStoreError("Local monitoring snapshot must be a JSON object.")

    @staticmethod
    def _finding_signatures(findings: list[dict[str, Any]]) -> set[str]:
        return {finding_signature(finding) for finding in findings}

    @staticmethod
    def _insert_event(
        connection: sqlite3.Connection,
        event: dict[str, Any],
    ) -> None:
        connection.execute(
            """
            INSERT OR REPLACE INTO monitoring_events (id, occurred_at, payload)
            VALUES (?, ?, ?)
            """,
            (
                event["id"],
                event["occurred_at"],
                json.dumps(event, ensure_ascii=False),
            ),
        )
        connection.execute(
            """
            DELETE FROM monitoring_events
            WHERE id NOT IN (
                SELECT id FROM monitoring_events ORDER BY rowid DESC LIMIT 1000
            )
            """
        )

    def _write_state(
        self,
        connection: sqlite3.Connection,
        state: dict[str, Any],
    ) -> None:
        connection.execute("DELETE FROM scans")
        connection.execute("DELETE FROM monitoring_events")
        connection.execute("DELETE FROM app_state")
        for scan in state["scans"]:
            record = ScanRecord.model_validate(scan).model_dump(mode="json")
            connection.execute(
                """
                INSERT INTO scans (id, image_id, source, status, started_at, payload)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record["id"],
                    record["image_id"],
                    record["source"],
                    record["status"],
                    record["started_at"],
                    json.dumps(record, ensure_ascii=False),
                ),
            )
        for finding in state["findings"]:
            record = VulnerabilityFinding.model_validate(finding).model_dump(mode="json")
            connection.execute(
                "INSERT INTO findings (scan_id, image_id, payload) VALUES (?, ?, ?)",
                (
                    record["scan_id"],
                    record["image_id"],
                    json.dumps(record, ensure_ascii=False),
                ),
            )
        for event in state["monitoring_events"][-1000:]:
            self._insert_event(connection, event)
        app_state = {
            "monitoring_snapshot": state.get(
                "monitoring_snapshot",
                {"initialized": False, "images": [], "last_checked_at": None},
            ),
            "settings": state.get("settings", {}),
        }
        connection.executemany(
            "INSERT INTO app_state (key, payload) VALUES (?, ?)",
            [
                (key, json.dumps(value, ensure_ascii=False))
                for key, value in app_state.items()
            ],
        )

    def _import_legacy_json(self, connection: sqlite3.Connection) -> None:
        legacy_path = self.path.with_name("state.json")
        if legacy_path == self.path or not legacy_path.exists():
            return
        imported = connection.execute(
            "SELECT value FROM metadata WHERE key = 'legacy_json_imported'"
        ).fetchone()
        has_scans = connection.execute("SELECT 1 FROM scans LIMIT 1").fetchone()
        if imported or has_scans:
            return
        state = LegacyJsonStore(legacy_path).read_state()
        self._validate_state(state)
        connection.execute("BEGIN IMMEDIATE")
        self._write_state(connection, state)
        connection.execute(
            "INSERT INTO metadata (key, value) VALUES ('legacy_json_imported', 'true')"
        )

    def _prune_expired(self, connection: sqlite3.Connection) -> None:
        cutoff = datetime.now(timezone.utc) - timedelta(days=self.retention_days)
        rows = connection.execute("SELECT id, started_at FROM scans").fetchall()
        expired_ids = []
        for row in rows:
            try:
                started_at = datetime.fromisoformat(
                    row["started_at"].replace("Z", "+00:00")
                )
            except ValueError as error:
                raise LocalStoreError("Stored scan record has an invalid start date.") from error
            if started_at.tzinfo is None:
                started_at = started_at.replace(tzinfo=timezone.utc)
            if started_at.astimezone(timezone.utc) < cutoff:
                expired_ids.append((row["id"],))
        if expired_ids:
            connection.executemany("DELETE FROM scans WHERE id = ?", expired_ids)

    @contextmanager
    def _connection(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 30000")
        try:
            with connection:
                yield connection
        finally:
            connection.close()
