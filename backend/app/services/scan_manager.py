import logging
import subprocess
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from threading import Lock
from typing import Protocol
from uuid import uuid4

from docker.errors import DockerException
from pydantic import ValidationError
from requests.exceptions import RequestException

from app.schemas.images import ImageSummary
from app.schemas.scans import ScanRecord, VulnerabilityFinding
from app.services.docker_engine import canonical_image_id
from app.services.trivy_scanner import TrivyScanError
from app.storage.local_store import LocalStore


logger = logging.getLogger(__name__)


class Scanner(Protocol):
    def scan_image(
        self,
        image_id: str,
        scan_id: str,
    ) -> list[VulnerabilityFinding]: ...


class ScanAlreadyActive(RuntimeError):
    pass


class ScanManager:
    def __init__(self, local_store: LocalStore, scanner: Scanner) -> None:
        self._local_store = local_store
        self._scanner = scanner
        self._executor = ThreadPoolExecutor(
            max_workers=1,
            thread_name_prefix="trivy-scan",
        )
        self._active_image_ids: set[str] = set()
        self._lock = Lock()

    def enqueue(self, image: ImageSummary) -> ScanRecord:
        image_id = canonical_image_id(image.image_id)
        with self._lock:
            if image_id in self._active_image_ids:
                raise ScanAlreadyActive(
                    "A scan for this image is already queued or running."
                )
            previous = self._local_store.latest_scans_by_image().get(image_id)
            if previous and previous["status"] in {"queued", "running"}:
                raise ScanAlreadyActive(
                    "A scan for this image is already queued or running."
                )

            scan = ScanRecord(
                id=str(uuid4()),
                image_id=image_id,
                image_tags=image.repo_tags,
                status="queued",
                started_at=datetime.now(timezone.utc),
            )
            self._local_store.save_scan_record(scan.model_dump(mode="json"))
            self._active_image_ids.add(image_id)
            future = self._executor.submit(self._run_scan, scan)
            future.add_done_callback(self._log_unhandled_failure)
            return scan

    def shutdown(self) -> None:
        self._executor.shutdown(wait=True, cancel_futures=True)

    def _run_scan(self, queued_scan: ScanRecord) -> None:
        started = time.monotonic()
        scan = queued_scan.model_dump(mode="json")
        try:
            scan["status"] = "running"
            self._local_store.save_scan_record(scan)
            findings = self._scanner.scan_image(scan["image_id"], scan["id"])
        except (
            DockerException,
            OSError,
            subprocess.SubprocessError,
            TrivyScanError,
            ValidationError,
            RequestException,
        ) as error:
            logger.exception("Scan failed for image %s", scan["image_id"])
            scan.update(
                {
                    "status": "failed",
                    "finished_at": _timestamp_now(),
                    "duration_ms": round((time.monotonic() - started) * 1000),
                    "error": str(error)[:2000] or error.__class__.__name__,
                }
            )
            self._local_store.save_scan_record(scan)
        else:
            scan.update(
                {
                    "status": "completed",
                    "finished_at": _timestamp_now(),
                    "duration_ms": round((time.monotonic() - started) * 1000),
                    "vulnerability_count": len(findings),
                    "error": None,
                }
            )
            self._local_store.save_scan_record(
                scan,
                findings=[finding.model_dump(mode="json") for finding in findings],
            )
        finally:
            with self._lock:
                self._active_image_ids.discard(scan["image_id"])

    @staticmethod
    def _log_unhandled_failure(future: Future[object]) -> None:
        if future.cancelled():
            return
        error = future.exception()
        if error is not None:
            logger.error(
                "Unexpected scan worker failure",
                exc_info=(type(error), error, error.__traceback__),
            )


def _timestamp_now() -> str:
    return datetime.now(timezone.utc).isoformat()
