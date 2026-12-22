import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from threading import Event

import docker
import pytest
from fastapi.testclient import TestClient

from app.api.dependencies import (
    get_docker_engine,
    get_local_store,
    get_scan_manager,
)
from app.core.config import Settings
from app.main import app
from app.schemas.images import ImageSummary
from app.schemas.scans import ScanRecord, VulnerabilityFinding
from app.services.docker_engine import InvalidImageIdentifier
from app.services.scan_manager import ScanManager
from app.services.trivy_scanner import TrivyScanner, parse_trivy_report
from app.storage.local_store import LocalStore


IMAGE_ID = "sha256:" + ("a" * 64)


class FakeDockerEngine:
    def list_images(self) -> list[ImageSummary]:
        return [
            ImageSummary(
                image_id=IMAGE_ID,
                repo_tags=["example/api:1.2"],
                size_bytes=2048,
                created_at="2026-01-02T03:04:05Z",
            )
        ]

    def get_image(self, image_id: str) -> ImageSummary:
        if image_id not in {IMAGE_ID, IMAGE_ID.removeprefix("sha256:")}:
            raise docker.errors.ImageNotFound("missing")
        return self.list_images()[0]

    def ping(self) -> bool:
        return True


class FakeScanManager:
    def enqueue(self, image: ImageSummary) -> ScanRecord:
        return ScanRecord(
            id="123e4567-e89b-12d3-a456-426614174000",
            image_id=image.image_id,
            image_tags=image.repo_tags,
            status="queued",
            started_at=datetime.now(timezone.utc),
        )


@pytest.fixture
def client(tmp_path: Path):
    local_store = LocalStore(tmp_path / "state.json")
    local_store.initialize()
    app.dependency_overrides[get_local_store] = lambda: local_store
    app.dependency_overrides[get_docker_engine] = lambda: FakeDockerEngine()
    app.dependency_overrides[get_scan_manager] = lambda: FakeScanManager()
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


def test_image_discovery_returns_inventory_without_fabricated_findings(client):
    response = client.get("/api/v1/images")

    assert response.status_code == 200
    payload = response.json()
    assert payload["total"] == 1
    assert payload["images"][0]["image_id"] == IMAGE_ID
    assert payload["images"][0]["scan_status"] == "not_scanned"
    assert payload["images"][0]["vulnerability_count"] is None


def test_image_discovery_filters_tags_and_paginates(client):
    response = client.get("/api/v1/images", params={"search": "API", "limit": 1})

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["images"][0]["repo_tags"] == ["example/api:1.2"]


def test_image_detail_rejects_non_digest_identifier(client):
    response = client.get("/api/v1/images/latest")

    assert response.status_code == 422


def test_image_detail_returns_not_found_for_unknown_valid_identifier(client):
    response = client.get(f"/api/v1/images/{'b' * 64}")

    assert response.status_code == 404


def test_scan_endpoint_queues_a_valid_local_image(client):
    response = client.post(f"/api/v1/images/{IMAGE_ID}/scan")

    assert response.status_code == 202
    assert response.json()["image_id"] == IMAGE_ID
    assert response.json()["status"] == "queued"


def test_scan_endpoint_rejects_non_image_identifiers(client):
    response = client.post("/api/v1/images/latest/scan")

    assert response.status_code == 422


def test_scan_all_queues_only_discovered_local_images(client):
    response = client.post("/api/v1/scans")

    assert response.status_code == 202
    assert response.json()["total_images"] == 1
    assert len(response.json()["queued"]) == 1
    assert response.json()["queued"][0]["image_id"] == IMAGE_ID


def test_health_reports_docker_connectivity(client):
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    assert response.json()["docker_engine"] == "available"


def test_api_exposes_no_docker_mutation_or_container_lifecycle_routes():
    api_paths = app.openapi()["paths"]
    mutating_routes = {
        (path, method.upper())
        for path, operations in api_paths.items()
        if path.startswith("/api/v1/")
        for method in operations
        if method.upper() in {"POST", "PUT", "PATCH", "DELETE"}
    }

    assert mutating_routes == {
        ("/api/v1/images/{image_id}/scan", "POST"),
        ("/api/v1/scans", "POST"),
    }
    assert not any(
        "container" in path or path.endswith("/build")
        for path in api_paths
    )


def test_latest_scan_data_is_persisted_and_returned(client, tmp_path: Path):
    local_store = LocalStore(tmp_path / "state.json")
    local_store.initialize()
    state = local_store.read_state()
    state["scans"].append(
        {
            "id": "scan-1",
            "image_id": IMAGE_ID,
            "status": "completed",
            "started_at": "2026-01-02T03:04:05Z",
            "finished_at": "2026-01-02T03:05:05Z",
            "vulnerability_count": 3,
        }
    )
    local_store.write_state(state)
    app.dependency_overrides[get_local_store] = lambda: local_store

    response = client.get("/api/v1/images")

    assert response.status_code == 200
    assert response.json()["images"][0]["vulnerability_count"] == 3
    assert response.json()["images"][0]["last_scanned_at"] == "2026-01-02T03:05:05Z"


def test_local_store_persists_scan_data_as_json(tmp_path: Path):
    path = tmp_path / "state.json"
    local_store = LocalStore(path)
    local_store.initialize()
    state = local_store.read_state()
    state["scans"].append(
        {
            "id": "scan-1",
            "image_id": IMAGE_ID,
            "status": "completed",
            "started_at": "2026-01-02T03:04:05Z",
            "finished_at": "2026-01-02T03:05:05Z",
            "vulnerability_count": 1,
        }
    )
    local_store.write_state(state)

    reopened_store = LocalStore(path)
    assert reopened_store.latest_scans_by_image()[IMAGE_ID]["id"] == "scan-1"
    assert path.read_text(encoding="utf-8").lstrip().startswith("{")


def test_invalid_identifier_is_rejected_by_validator():
    from app.services.docker_engine import canonical_image_id

    with pytest.raises(InvalidImageIdentifier):
        canonical_image_id("latest")


def test_docker_image_list_epoch_timestamp_is_normalized():
    from app.services.docker_engine import DockerEngine

    image = DockerEngine._to_summary(
        image_id=IMAGE_ID,
        repo_tags=[],
        size_bytes=0,
        created_at=0,
        architecture=None,
        operating_system=None,
    )

    assert image.created_at.isoformat() == "1970-01-01T00:00:00+00:00"


def test_trivy_report_maps_real_finding_fields():
    findings = parse_trivy_report(
        {
            "Results": [
                {
                    "Target": "usr/lib/libssl3.so",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2026-1234",
                            "Title": "Example vulnerability",
                            "Severity": "HIGH",
                            "PkgName": "openssl",
                            "InstalledVersion": "3.0.1",
                            "FixedVersion": "3.0.2",
                            "Description": "A test description.",
                            "References": ["https://example.test/cve"],
                            "CVSS": {"nvd": {"V3Score": 8.1}},
                        }
                    ],
                }
            ]
        },
        IMAGE_ID,
        "scan-123",
    )

    assert len(findings) == 1
    assert findings[0].scan_id == "scan-123"
    assert findings[0].cve_id == "CVE-2026-1234"
    assert findings[0].package_name == "openssl"
    assert findings[0].cvss_score == 8.1


def test_trivy_scanner_passes_array_arguments_and_removes_archive(tmp_path: Path):
    observed: dict[str, object] = {}

    class FakeDockerEngine:
        def export_image(self, image_id: str, destination: Path) -> None:
            assert image_id == IMAGE_ID
            destination.write_bytes(b"local image archive")

        def close(self) -> None:
            pass

    def fake_run(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        observed["command"] = command
        observed["kwargs"] = kwargs
        output_path = Path(command[command.index("--output") + 1])
        output_path.write_text(json.dumps({"Results": []}), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    settings = Settings(
        state_path=tmp_path / "state.json",
        trivy_binary="trivy-test",
        trivy_cache_path=tmp_path / "trivy-cache",
        scan_timeout_seconds=20,
    )
    scanner = TrivyScanner(
        settings,
        docker_engine_factory=lambda _: FakeDockerEngine(),
        run_process=fake_run,
    )

    assert scanner.scan_image(IMAGE_ID, "scan-123") == []
    command = observed["command"]
    assert isinstance(command, list)
    assert command[:2] == ["trivy-test", "image"]
    assert "--input" in command
    assert "shell" not in observed["kwargs"]
    assert not Path(command[command.index("--input") + 1]).exists()


def test_scan_manager_persists_completed_scan_and_findings(tmp_path: Path):
    store = LocalStore(tmp_path / "state.json")
    store.initialize()
    completed = Event()
    finding = VulnerabilityFinding(
        scan_id="",
        image_id=IMAGE_ID,
        target="libssl",
        cve_id="CVE-2026-1234",
        title="Example vulnerability",
        severity="HIGH",
        package_name="openssl",
        installed_version="3.0.1",
        fixed_version="3.0.2",
        cvss_score=8.1,
        description="A test description.",
        references=[],
    )

    class FakeScanner:
        def scan_image(
            self,
            image_id: str,
            scan_id: str,
        ) -> list[VulnerabilityFinding]:
            completed.set()
            return [finding.model_copy(update={"scan_id": scan_id})]

    manager = ScanManager(store, FakeScanner())
    image = ImageSummary(
        image_id=IMAGE_ID,
        repo_tags=["example/api:1.2"],
        size_bytes=2048,
        created_at="2026-01-02T03:04:05Z",
    )
    try:
        queued = manager.enqueue(image)
        assert completed.wait(timeout=2)
        deadline = time.monotonic() + 2
        saved = store.latest_scans_by_image()[IMAGE_ID]
        while saved["status"] != "completed" and time.monotonic() < deadline:
            time.sleep(0.01)
            saved = store.latest_scans_by_image()[IMAGE_ID]
        assert saved["id"] == queued.id
        assert saved["status"] == "completed"
        assert saved["vulnerability_count"] == 1
        assert store.read_state()["findings"][0]["cve_id"] == "CVE-2026-1234"
    finally:
        manager.shutdown()


def test_vulnerability_api_returns_persisted_findings(client, tmp_path: Path):
    store = LocalStore(tmp_path / "state.json")
    store.initialize()
    scan_id = "123e4567-e89b-12d3-a456-426614174000"
    store.save_scan_record(
        {
            "id": scan_id,
            "image_id": IMAGE_ID,
            "image_tags": ["example/api:1.2"],
            "status": "completed",
            "started_at": "2026-01-02T03:04:05Z",
            "finished_at": "2026-01-02T03:05:05Z",
            "vulnerability_count": 1,
        },
        findings=[
            VulnerabilityFinding(
                scan_id=scan_id,
                image_id=IMAGE_ID,
                target="libssl",
                cve_id="CVE-2026-1234",
                title="Example vulnerability",
                severity="HIGH",
                package_name="openssl",
                installed_version="3.0.1",
                fixed_version="3.0.2",
                cvss_score=8.1,
                description="A test description.",
                references=[],
            ).model_dump(mode="json")
        ],
    )
    app.dependency_overrides[get_local_store] = lambda: store

    response = client.get(
        "/api/v1/vulnerabilities",
        params={"severity": "high", "search": "openssl"},
    )

    assert response.status_code == 200
    assert response.json()["total"] == 1
    assert response.json()["findings"][0]["cve_id"] == "CVE-2026-1234"


def test_vulnerability_api_and_reports_exclude_removed_images(client, tmp_path: Path):
    store = LocalStore(tmp_path / "removed-image-state.json")
    store.initialize()
    current_scan_id = "123e4567-e89b-12d3-a456-426614174000"
    removed_scan_id = "223e4567-e89b-12d3-a456-426614174000"
    removed_image_id = "sha256:" + ("b" * 64)

    store.save_scan_record(
        _completed_scan(current_scan_id, "2026-01-02T03:04:05Z"),
        findings=[_finding(current_scan_id, "CVE-2026-1234")],
    )
    removed_scan = _completed_scan(removed_scan_id, "2026-01-03T03:04:05Z")
    removed_scan["image_id"] = removed_image_id
    removed_scan["image_tags"] = ["example/removed:latest"]
    removed_finding = _finding(removed_scan_id, "CVE-2026-5678")
    removed_finding["image_id"] = removed_image_id
    store.save_scan_record(removed_scan, findings=[removed_finding])
    app.dependency_overrides[get_local_store] = lambda: store

    vulnerabilities = client.get("/api/v1/vulnerabilities")
    report = client.get("/api/v1/reports/json")

    assert vulnerabilities.status_code == 200
    assert vulnerabilities.json()["total"] == 1
    assert vulnerabilities.json()["findings"][0]["image_id"] == IMAGE_ID
    assert report.status_code == 200
    assert report.json()["total_findings"] == 1
    assert report.json()["findings"][0]["image_id"] == IMAGE_ID


def _finding(scan_id: str, cve_id: str, package_name: str = "openssl") -> dict:
    return VulnerabilityFinding(
        scan_id=scan_id,
        image_id=IMAGE_ID,
        target="libssl",
        cve_id=cve_id,
        title="Example vulnerability",
        severity="HIGH",
        package_name=package_name,
        installed_version="3.0.1",
        fixed_version="3.0.2",
        cvss_score=8.1,
        description="A test description.",
        references=["https://example.test/advisory"],
    ).model_dump(mode="json")


def _completed_scan(scan_id: str, started_at: str) -> dict:
    return {
        "id": scan_id,
        "image_id": IMAGE_ID,
        "image_tags": ["example/api:1.2"],
        "status": "completed",
        "started_at": started_at,
        "finished_at": started_at,
        "duration_ms": 1000,
        "vulnerability_count": 1,
        "error": None,
    }


def test_report_exports_include_latest_real_findings(client, tmp_path: Path):
    store = LocalStore(tmp_path / "report-state.json")
    store.initialize()
    scan_id = "123e4567-e89b-12d3-a456-426614174000"
    store.save_scan_record(
        _completed_scan(scan_id, "2026-01-02T03:04:05Z"),
        findings=[_finding(scan_id, "CVE-2026-1234")],
    )
    app.dependency_overrides[get_local_store] = lambda: store

    csv_response = client.get("/api/v1/reports/csv", params={"severity": "high"})
    json_response = client.get("/api/v1/reports/json")
    pdf_response = client.get("/api/v1/reports/pdf")

    assert csv_response.status_code == 200
    assert "attachment;" in csv_response.headers["content-disposition"]
    assert "CVE-2026-1234" in csv_response.text
    assert "openssl" in csv_response.text
    assert json_response.status_code == 200
    assert json_response.json()["total_findings"] == 1
    assert json_response.json()["findings"][0]["scan_id"] == scan_id
    assert pdf_response.status_code == 200
    assert pdf_response.content.startswith(b"%PDF-1.4")
    assert pdf_response.content.rstrip().endswith(b"%%EOF")
    assert b"CVE-2026-1234" in pdf_response.content
    xref_offset = int(pdf_response.content.rsplit(b"startxref\n", 1)[1].splitlines()[0])
    assert pdf_response.content[xref_offset:].startswith(b"xref\n")
    xref_lines = pdf_response.content[xref_offset:].splitlines()
    object_count = int(xref_lines[1].split()[1])
    for object_id, entry in enumerate(xref_lines[3 : 3 + object_count - 1], start=1):
        object_offset = int(entry[:10])
        assert pdf_response.content[object_offset:].startswith(
            f"{object_id} 0 obj\n".encode("ascii")
        )


def test_report_csv_escapes_spreadsheet_formulas(client, tmp_path: Path):
    store = LocalStore(tmp_path / "formula-state.json")
    store.initialize()
    scan_id = "123e4567-e89b-12d3-a456-426614174000"
    finding = _finding(scan_id, "CVE-2026-1234", package_name="=HYPERLINK()")
    store.save_scan_record(
        _completed_scan(scan_id, "2026-01-02T03:04:05Z"),
        findings=[finding],
    )
    app.dependency_overrides[get_local_store] = lambda: store

    response = client.get("/api/v1/reports/csv")

    assert response.status_code == 200
    assert "'=HYPERLINK()" in response.text


def test_monitoring_api_persists_inventory_changes(client, tmp_path: Path):
    store = LocalStore(tmp_path / "monitor-state.json")
    store.initialize()
    image_a = ImageSummary(
        image_id=IMAGE_ID,
        repo_tags=["example/api:1.2"],
        size_bytes=2048,
        created_at="2026-01-02T03:04:05Z",
    )
    image_b_id = "sha256:" + ("b" * 64)
    image_c_id = "sha256:" + ("c" * 64)
    engine = FakeDockerEngine()
    image_c = ImageSummary(
        image_id=image_c_id,
        repo_tags=["example/old:latest"],
        size_bytes=1024,
        created_at="2026-01-02T03:04:05Z",
    )
    engine.list_images = lambda: [image_a, image_c]
    app.dependency_overrides[get_local_store] = lambda: store
    app.dependency_overrides[get_docker_engine] = lambda: engine

    initial = client.get("/api/v1/monitoring/events")
    assert initial.status_code == 200
    assert initial.json()["events"] == []
    assert initial.json()["images_monitored"] == 2

    engine.list_images = lambda: [
        image_a.model_copy(update={"repo_tags": ["example/api:2.0"]}),
        ImageSummary(
            image_id=image_b_id,
            repo_tags=["example/worker:latest"],
            size_bytes=1024,
            created_at="2026-01-02T03:04:05Z",
        ),
    ]
    changed = client.get("/api/v1/monitoring/events")

    assert changed.status_code == 200
    events = changed.json()["events"]
    assert {event["event_type"] for event in events} == {
        "image_tags_changed",
        "image_discovered",
        "image_removed",
    }
    assert changed.json()["images_monitored"] == 2
    reopened_store = LocalStore(tmp_path / "monitor-state.json")
    assert len(reopened_store.read_state()["monitoring_events"]) == 3


def test_successful_rescan_records_finding_changes_but_failed_scan_does_not(
    tmp_path: Path,
):
    store = LocalStore(tmp_path / "rescan-state.json")
    store.initialize()
    first_scan = "123e4567-e89b-12d3-a456-426614174000"
    same_findings_scan = "123e4567-e89b-12d3-a456-426614174001"
    changed_findings_scan = "123e4567-e89b-12d3-a456-426614174002"
    failed_scan = "123e4567-e89b-12d3-a456-426614174003"
    store.save_scan_record(
        _completed_scan(first_scan, "2026-01-02T03:04:05Z"),
        findings=[_finding(first_scan, "CVE-2026-1234")],
    )
    store.save_scan_record(
        _completed_scan(same_findings_scan, "2026-01-02T03:05:05Z"),
        findings=[_finding(same_findings_scan, "CVE-2026-1234")],
    )
    assert store.read_state()["monitoring_events"] == []

    store.save_scan_record(
        _completed_scan(changed_findings_scan, "2026-01-02T03:06:05Z"),
        findings=[_finding(changed_findings_scan, "CVE-2026-5678")],
    )
    assert store.read_state()["monitoring_events"][0]["event_type"] == "findings_changed"
    assert store.read_state()["monitoring_events"][0]["added_count"] == 1
    assert store.read_state()["monitoring_events"][0]["removed_count"] == 1

    failed = _completed_scan(failed_scan, "2026-01-02T03:07:05Z")
    failed.update({"status": "failed", "error": "scanner unavailable"})
    store.save_scan_record(failed)
    assert len(store.read_state()["monitoring_events"]) == 1
