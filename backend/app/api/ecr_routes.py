from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field

from app.api.dependencies import get_ecr_service, get_local_store, get_scan_manager
from app.schemas.scans import (
    ECRImage,
    ECRImageListResponse,
    ECRProfile,
    ECRRepository,
    ScanRecord,
)
from app.services.ecr import ECRService, ECRServiceError
from app.services.image_health import calculate_image_health_score
from app.services.scan_manager import ScanAlreadyActive, ScanManager
from app.storage.local_store import LocalStore


ecr_router = APIRouter(prefix="/api/v1/ecr", tags=["ECR"])


class ECRScanRequest(BaseModel):
    profile: str = Field(min_length=1, max_length=128)
    region: str = Field(min_length=1, max_length=32)
    repository: str = Field(min_length=1, max_length=256)
    digest: str = Field(min_length=71, max_length=71)


@ecr_router.get("/profiles", response_model=list[ECRProfile])
def list_profiles(service: ECRService = Depends(get_ecr_service)) -> list[ECRProfile]:
    try:
        return [ECRProfile(name=name) for name in service.list_profiles()]
    except ECRServiceError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error


@ecr_router.get("/repositories", response_model=list[ECRRepository])
def list_repositories(
    profile: str = Query(min_length=1, max_length=128),
    region: str = Query(min_length=1, max_length=32),
    service: ECRService = Depends(get_ecr_service),
) -> list[ECRRepository]:
    try:
        return service.list_repositories(profile, region)
    except ECRServiceError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error


@ecr_router.get("/images", response_model=ECRImageListResponse)
def list_images(
    profile: str = Query(min_length=1, max_length=128),
    region: str = Query(min_length=1, max_length=32),
    repository: str = Query(min_length=1, max_length=256),
    service: ECRService = Depends(get_ecr_service),
    local_store: LocalStore = Depends(get_local_store),
) -> ECRImageListResponse:
    try:
        images = service.list_images(profile, region, repository)
    except ECRServiceError as error:
        raise HTTPException(status_code=502, detail=str(error)) from error
    latest = local_store.latest_scans_by_image()
    findings_by_scan: dict[str, list[dict[str, object]]] = {}
    for finding in local_store.read_state()["findings"]:
        if isinstance(finding, dict) and isinstance(finding.get("scan_id"), str):
            findings_by_scan.setdefault(finding["scan_id"], []).append(finding)
    enriched: list[ECRImage] = []
    for image in images:
        scan = latest.get(image.image_id)
        if scan:
            score = (
                calculate_image_health_score(
                    findings_by_scan.get(scan["id"], [])
                )
                if scan["status"] == "completed"
                else None
            )
            image = ECRImage.model_validate(
                {
                    **image.model_dump(mode="python"),
                    "scan_status": scan["status"],
                    "last_scanned_at": scan.get("finished_at"),
                    "vulnerability_count": scan.get("vulnerability_count"),
                    "health_score": score,
                }
            )
        enriched.append(image)
    return ECRImageListResponse(images=enriched, total=len(enriched))


@ecr_router.post(
    "/scans",
    response_model=ScanRecord,
    status_code=status.HTTP_202_ACCEPTED,
)
def scan_ecr_image(
    body: ECRScanRequest,
    service: ECRService = Depends(get_ecr_service),
    scan_manager: ScanManager = Depends(get_scan_manager),
) -> ScanRecord:
    try:
        target = service.create_scan_target(
            body.profile,
            body.region,
            body.repository,
            body.digest,
        )
        return scan_manager.enqueue(target)
    except ECRServiceError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except ScanAlreadyActive as error:
        raise HTTPException(status_code=409, detail=str(error)) from error
