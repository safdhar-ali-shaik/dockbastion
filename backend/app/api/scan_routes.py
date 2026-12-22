import logging
from uuid import UUID

from docker.errors import DockerException, ImageNotFound
from fastapi import APIRouter, Depends, HTTPException, Query, status
from requests.exceptions import RequestException

from app.api.dependencies import (
    get_docker_engine,
    get_local_image_ids,
    get_local_store,
    get_scan_manager,
)
from app.schemas.scans import (
    ScanAllResponse,
    ScanHistoryResponse,
    ScanRecord,
    ScanSubmission,
    VulnerabilityListResponse,
)
from app.services.docker_engine import (
    DockerEngine,
    DockerResponseError,
    InvalidImageIdentifier,
    canonical_image_id,
)
from app.services.scan_manager import ScanAlreadyActive, ScanManager
from app.storage.local_store import LocalStore
from app.services.vulnerability_data import (
    SEVERITY_ORDER,
    latest_vulnerability_findings,
)


logger = logging.getLogger(__name__)
scan_router = APIRouter(prefix="/api/v1")
@scan_router.post(
    "/images/{image_id}/scan",
    response_model=ScanRecord,
    status_code=status.HTTP_202_ACCEPTED,
)
def scan_image(
    image_id: str,
    engine: DockerEngine = Depends(get_docker_engine),
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> ScanRecord:
    try:
        canonical_id = canonical_image_id(image_id)
    except InvalidImageIdentifier as error:
        raise HTTPException(status_code=422, detail=str(error)) from error

    try:
        image = engine.get_image(canonical_id)
    except ImageNotFound as error:
        raise HTTPException(
            status_code=404,
            detail="Docker image was not found.",
        ) from error
    except DockerResponseError as error:
        logger.exception("Docker Engine returned invalid metadata for %s", image_id)
        raise HTTPException(
            status_code=502,
            detail="Docker Engine returned invalid image metadata.",
        ) from error
    except (DockerException, RequestException) as error:
        logger.exception("Docker image inspection failed for %s", image_id)
        raise HTTPException(
            status_code=503,
            detail="Docker Engine is unavailable or denied image inspection.",
        ) from error

    try:
        return scan_manager.enqueue(image)
    except ScanAlreadyActive as error:
        raise HTTPException(status_code=409, detail=str(error)) from error


@scan_router.post(
    "/scans",
    response_model=ScanAllResponse,
    status_code=status.HTTP_202_ACCEPTED,
)
def scan_all_images(
    engine: DockerEngine = Depends(get_docker_engine),
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> ScanAllResponse:
    try:
        images = engine.list_images()
    except DockerResponseError as error:
        logger.exception("Docker Engine returned invalid image metadata")
        raise HTTPException(
            status_code=502,
            detail="Docker Engine returned invalid image metadata.",
        ) from error
    except (DockerException, RequestException) as error:
        logger.exception("Docker image discovery failed")
        raise HTTPException(
            status_code=503,
            detail="Docker Engine is unavailable or denied image discovery.",
        ) from error

    queued: list[ScanSubmission] = []
    skipped = 0
    for image in images:
        try:
            scan = scan_manager.enqueue(image)
        except ScanAlreadyActive:
            skipped += 1
            continue
        queued.append(
            ScanSubmission(
                scan_id=scan.id,
                image_id=scan.image_id,
                status=scan.status,
            )
        )
    return ScanAllResponse(
        queued=queued,
        total_images=len(images),
        skipped=skipped,
    )


@scan_router.get("/scans", response_model=ScanHistoryResponse)
def list_scans(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    local_store: LocalStore = Depends(get_local_store),
) -> ScanHistoryResponse:
    scans = local_store.read_state()["scans"]
    if not all(isinstance(scan, dict) for scan in scans):
        raise HTTPException(status_code=500, detail="Stored scan history is malformed.")
    scans.sort(
        key=lambda scan: (str(scan.get("started_at", "")), str(scan.get("id", ""))),
        reverse=True,
    )
    total = len(scans)
    return ScanHistoryResponse(
        scans=[ScanRecord.model_validate(scan) for scan in scans[offset : offset + limit]],
        total=total,
    )


@scan_router.get("/scans/{scan_id}", response_model=ScanRecord)
def get_scan(
    scan_id: str,
    local_store: LocalStore = Depends(get_local_store),
) -> ScanRecord:
    try:
        UUID(scan_id)
    except ValueError as error:
        raise HTTPException(status_code=422, detail="Scan ID must be a UUID.") from error

    scan = next(
        (
            item
            for item in local_store.read_state()["scans"]
            if isinstance(item, dict) and item.get("id") == scan_id
        ),
        None,
    )
    if scan is None:
        raise HTTPException(status_code=404, detail="Scan was not found.")
    return ScanRecord.model_validate(scan)


@scan_router.get("/vulnerabilities", response_model=VulnerabilityListResponse)
def list_vulnerabilities(
    severity: str | None = Query(default=None, max_length=20),
    search: str | None = Query(default=None, max_length=200),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    current_image_ids: set[str] = Depends(get_local_image_ids),
    local_store: LocalStore = Depends(get_local_store),
) -> VulnerabilityListResponse:
    normalized_severity = severity.upper() if severity else None
    if normalized_severity and normalized_severity not in SEVERITY_ORDER:
        raise HTTPException(status_code=422, detail="Unsupported severity filter.")

    state = local_store.read_state()
    findings = latest_vulnerability_findings(state, current_image_ids)
    if normalized_severity:
        findings = [
            finding
            for finding in findings
            if finding.severity.upper() == normalized_severity
        ]
    if search:
        normalized_search = search.casefold()
        findings = [
            finding
            for finding in findings
            if normalized_search
            in " ".join(
                (
                    finding.cve_id,
                    finding.title,
                    finding.package_name,
                    finding.image_id,
                    finding.target,
                    finding.description,
                )
            ).casefold()
        ]
    total = len(findings)
    return VulnerabilityListResponse(
        findings=findings[offset : offset + limit],
        total=total,
    )
