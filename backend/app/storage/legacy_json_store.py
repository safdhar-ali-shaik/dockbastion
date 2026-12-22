import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from threading import RLock
from typing import Any
from uuid import uuid4

from app.schemas.scans import MonitoringEvent, ScanRecord, VulnerabilityFinding
from app.services.vulnerability_data import finding_signature


class LocalStoreError(RuntimeError):
    pass


class LegacyJsonStore:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = RLock()

    def initialize(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if not self.path.exists():
                self._write_unlocked(self._empty_state())
            else:
                self._load_unlocked()

    def read_state(self) -> dict[str, Any]:
        with self._lock:
            return self._load_unlocked()

    def write_state(self, state: dict[str, Any]) -> None:
        self._validate_state(state)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._write_unlocked(state)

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
        with self._lock:
            state = self._load_unlocked()
            previous_success = self._previous_successful_scan(
                state["scans"],
                scan_record["image_id"],
                scan_id,
            )
            previous_findings = [
                finding
                for finding in state["findings"]
                if isinstance(finding, dict)
                and finding.get("image_id") == scan_record["image_id"]
            ]
            state["scans"] = [
                existing
                for existing in state["scans"]
                if not isinstance(existing, dict) or existing.get("id") != scan_id
            ]
            state["scans"].append(scan_record)
            if finding_records is not None:
                state["findings"] = [
                    finding
                    for finding in state["findings"]
                    if not isinstance(finding, dict)
                    or finding.get("image_id") != scan_record["image_id"]
                ]
                state["findings"].extend(finding_records)
                if (
                    scan_record["status"] == "completed"
                    and previous_success
                    and self._finding_signatures(previous_findings)
                    != self._finding_signatures(finding_records)
                ):
                    old_signatures = self._finding_signatures(previous_findings)
                    new_signatures = self._finding_signatures(finding_records)
                    added_count = len(new_signatures - old_signatures)
                    removed_count = len(old_signatures - new_signatures)
                    event = MonitoringEvent(
                        id=str(uuid4()),
                        event_type="findings_changed",
                        image_id=scan_record["image_id"],
                        image_tags=scan_record["image_tags"],
                        occurred_at=scan_record["finished_at"] or datetime.now(timezone.utc),
                        message=(
                            f"Successful rescan changed vulnerability findings "
                            f"({len(old_signatures)} to {len(new_signatures)})."
                        ),
                        previous_count=len(old_signatures),
                        current_count=len(new_signatures),
                        added_count=added_count,
                        removed_count=removed_count,
                    )
                    state["monitoring_events"].append(event.model_dump(mode="json"))
                    state["monitoring_events"] = state["monitoring_events"][-1000:]
            self._write_unlocked(state)

    def observe_images(self, images: list[dict[str, Any]]) -> dict[str, Any]:
        current_snapshot = {
            image["image_id"]: sorted(set(image["repo_tags"]))
            for image in images
        }
        checked_at = datetime.now(timezone.utc)
        with self._lock:
            state = self._load_unlocked()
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

            initialized = previous_snapshot.get("initialized") is True
            if initialized:
                for image_id, tags in current_snapshot.items():
                    old_tags = previous.get(image_id)
                    if old_tags is None:
                        event = MonitoringEvent(
                            id=str(uuid4()),
                            event_type="image_discovered",
                            image_id=image_id,
                            image_tags=tags,
                            occurred_at=checked_at,
                            message=f"New local image discovered: {', '.join(tags) or 'untagged image'}.",
                        )
                        events.append(event.model_dump(mode="json"))
                    elif sorted(set(old_tags)) != tags:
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
                            message=f"Local image removed: {', '.join(old_tags) or 'untagged image'}.",
                        )
                        events.append(event.model_dump(mode="json"))

            if events or not initialized:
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
                self._write_unlocked(state)
            return {
                "events": state["monitoring_events"],
                "images_monitored": len(current_snapshot),
                "last_checked_at": checked_at.isoformat(),
            }

    def recover_incomplete_scans(self) -> None:
        state = self.read_state()
        recovered = False
        finished_at = datetime.now(timezone.utc).isoformat()
        for scan in state["scans"]:
            if isinstance(scan, dict) and scan.get("status") in {"queued", "running"}:
                scan["status"] = "failed"
                scan["finished_at"] = finished_at
                scan["error"] = "Scan interrupted by application restart."
                recovered = True
        if recovered:
            self.write_state(state)

    def latest_scans_by_image(self) -> dict[str, dict[str, Any]]:
        state = self.read_state()
        latest: dict[str, dict[str, Any]] = {}
        for scan in state["scans"]:
            if not isinstance(scan, dict):
                raise LocalStoreError("Stored scan records must be JSON objects.")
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
    def _empty_state() -> dict[str, Any]:
        return {
            "schema_version": 1,
            "scans": [],
            "findings": [],
            "monitoring_events": [],
            "monitoring_snapshot": {
                "initialized": False,
                "images": [],
                "last_checked_at": None,
            },
            "settings": {},
        }

    @staticmethod
    def _validate_state(state: dict[str, Any]) -> None:
        if not isinstance(state, dict) or state.get("schema_version") != 1:
            raise LocalStoreError("Unsupported local data format.")
        if any(
            not isinstance(state.get(key), list)
            for key in ("scans", "findings", "monitoring_events")
        ):
            raise LocalStoreError("Local scan data collections must be JSON arrays.")
        if not isinstance(state.get("settings"), dict):
            raise LocalStoreError("Local settings must be a JSON object.")
        if "monitoring_snapshot" in state and not isinstance(
            state["monitoring_snapshot"], dict
        ):
            raise LocalStoreError("Local monitoring snapshot must be a JSON object.")

    def _load_unlocked(self) -> dict[str, Any]:
        try:
            with self.path.open("r", encoding="utf-8") as state_file:
                state = json.load(state_file)
        except FileNotFoundError:
            return self._empty_state()
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise LocalStoreError(
                f"Local state file '{self.path}' is not valid JSON."
            ) from error

        self._validate_state(state)
        state.setdefault(
            "monitoring_snapshot",
            {"initialized": False, "images": [], "last_checked_at": None},
        )
        return state

    @staticmethod
    def _previous_successful_scan(
        scans: list[Any],
        image_id: str,
        excluding_scan_id: str,
    ) -> bool:
        return any(
            isinstance(scan, dict)
            and scan.get("image_id") == image_id
            and scan.get("id") != excluding_scan_id
            and scan.get("status") == "completed"
            for scan in scans
        )

    @staticmethod
    def _finding_signatures(findings: list[dict[str, Any]]) -> set[str]:
        return {finding_signature(finding) for finding in findings}

    def _write_unlocked(self, state: dict[str, Any]) -> None:
        file_descriptor, temporary_name = tempfile.mkstemp(
            dir=self.path.parent,
            prefix=f".{self.path.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(file_descriptor, "w", encoding="utf-8") as state_file:
                json.dump(state, state_file, ensure_ascii=False, indent=2)
                state_file.write("\n")
                state_file.flush()
                os.fsync(state_file.fileno())
            os.replace(temporary_name, self.path)
        finally:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
