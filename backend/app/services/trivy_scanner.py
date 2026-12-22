import json
import os
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

from app.core.config import Settings
from app.schemas.scans import ScanTarget, VulnerabilityFinding
from app.services.docker_engine import DockerEngine, create_docker_engine


class TrivyScanError(RuntimeError):
    pass


class TrivyScanner:
    def __init__(
        self,
        settings: Settings,
        docker_engine_factory: Callable[[Settings], DockerEngine] = create_docker_engine,
        run_process: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    ) -> None:
        self._settings = settings
        self._docker_engine_factory = docker_engine_factory
        self._run_process = run_process

    def scan_image(
        self,
        target: ScanTarget | str,
        scan_id: str,
    ) -> list[VulnerabilityFinding]:
        if isinstance(target, str):
            target = ScanTarget(image_id=target)
        cache_path = self._settings.trivy_cache_path
        cache_path.mkdir(parents=True, exist_ok=True)
        work_path = self._settings.scan_work_path
        work_path.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix="dockbastion-scan-",
            dir=work_path,
        ) as temporary_directory:
            report_path = Path(temporary_directory) / "report.json"
            command = [
                self._settings.trivy_binary,
                "image",
                "--scanners",
                "vuln",
                "--format",
                "json",
                "--output",
                str(report_path),
                "--cache-dir",
                str(cache_path),
                # The filesystem scan cache locks across processes.
                "--cache-backend",
                "memory",
                "--quiet",
            ]
            if target.source == "local":
                archive_path = Path(temporary_directory) / "image.tar"
                engine = self._docker_engine_factory(self._settings)
                try:
                    engine.export_image(target.image_id, archive_path)
                finally:
                    engine.close()
                command[2:2] = ["--input", str(archive_path)]
            else:
                if not target.image_ref or not target.aws_profile:
                    raise TrivyScanError("ECR scan target is missing its registry credentials.")
                command[2:2] = ["--image-src", "remote"]
                command.append(target.image_ref)
            try:
                process_env = {
                    **os.environ,
                    "TRIVY_CACHE_DIR": str(cache_path),
                }
                if target.aws_profile:
                    process_env["AWS_PROFILE"] = target.aws_profile
                    process_env["AWS_SDK_LOAD_CONFIG"] = "1"
                result = self._run_process(
                    command,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=self._settings.scan_timeout_seconds,
                    env=process_env,
                )
            except subprocess.TimeoutExpired as error:
                raise TrivyScanError(
                    f"Trivy scan exceeded {self._settings.scan_timeout_seconds} seconds."
                ) from error

            if result.returncode != 0:
                detail = result.stderr.strip()[:2000]
                raise TrivyScanError(
                    detail or f"Trivy exited with status {result.returncode}."
                )

            try:
                report: Any = json.loads(report_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                raise TrivyScanError("Trivy did not produce valid JSON output.") from error

            return parse_trivy_report(report, target.image_id, scan_id)


def parse_trivy_report(
    report: Any,
    image_id: str,
    scan_id: str,
) -> list[VulnerabilityFinding]:
    if not isinstance(report, dict) or "Results" not in report:
        raise TrivyScanError("Trivy report is missing its results collection.")
    results = report["Results"]
    if results is None:
        return []
    if not isinstance(results, list):
        raise TrivyScanError("Trivy report results must be an array.")

    findings: list[VulnerabilityFinding] = []
    for result in results:
        if not isinstance(result, dict):
            raise TrivyScanError("Trivy returned a malformed scan result.")
        target = result.get("Target")
        if not isinstance(target, str):
            raise TrivyScanError("Trivy result is missing its target.")
        vulnerabilities = result.get("Vulnerabilities")
        if vulnerabilities is None:
            continue
        if not isinstance(vulnerabilities, list):
            raise TrivyScanError("Trivy vulnerabilities must be an array.")

        for vulnerability in vulnerabilities:
            if not isinstance(vulnerability, dict):
                raise TrivyScanError("Trivy returned a malformed vulnerability.")
            cve_id = vulnerability.get("VulnerabilityID")
            package_name = vulnerability.get("PkgName")
            installed_version = vulnerability.get("InstalledVersion")
            severity = vulnerability.get("Severity")
            if not all(
                isinstance(value, str) and value
                for value in (cve_id, package_name, installed_version, severity)
            ):
                raise TrivyScanError(
                    "Trivy vulnerability is missing its ID, package, version, or severity."
                )

            references = vulnerability.get("References")
            if references is None:
                references = []
            if not isinstance(references, list) or not all(
                isinstance(reference, str) for reference in references
            ):
                raise TrivyScanError("Trivy returned invalid vulnerability references.")

            findings.append(
                VulnerabilityFinding(
                    scan_id=scan_id,
                    image_id=image_id,
                    target=target,
                    cve_id=cve_id,
                    title=vulnerability.get("Title") or "",
                    severity=severity,
                    package_name=package_name,
                    installed_version=installed_version,
                    fixed_version=vulnerability.get("FixedVersion") or None,
                    cvss_score=_cvss_score(vulnerability.get("CVSS")),
                    description=vulnerability.get("Description") or "",
                    references=references,
                )
            )
    return findings


def _cvss_score(cvss: Any) -> float | None:
    if cvss is None:
        return None
    if not isinstance(cvss, dict):
        raise TrivyScanError("Trivy returned invalid CVSS metadata.")

    scores: list[float] = []
    for source in cvss.values():
        if not isinstance(source, dict):
            continue
        for key in ("V3Score", "V2Score"):
            value = source.get(key)
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                if 0 <= value <= 10:
                    scores.append(float(value))
    return max(scores) if scores else None
