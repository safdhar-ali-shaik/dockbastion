import logging
from collections.abc import Mapping
from typing import Any

from docker.errors import DockerException, ImageNotFound
from fastapi import APIRouter, Depends, HTTPException, Query
from requests.exceptions import RequestException

from app.api.dependencies import get_docker_engine, get_local_images, get_local_store
from app.core.config import get_settings
from app.schemas.images import HealthResponse, ImageListResponse, ImageSummary
from app.services.image_health import calculate_image_health_score
from app.storage.local_store import LocalStore
from app.services.docker_engine import (
    DockerEngine,
    DockerResponseError,
    InvalidImageIdentifier,
    canonical_image_id,
)


logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/v1")


def _with_scan_state(
    image: ImageSummary,
    scan: Mapping[str, Any],
    health_score: int | None,
) -> ImageSummary:
    data = image.model_dump()
    data.update(
        {
            "scan_status": scan["status"],
            "last_scanned_at": scan["finished_at"],
            "vulnerability_count": scan["vulnerability_count"],
            "health_score": health_score,
        }
    )
    return ImageSummary.model_validate(data)


@router.get("/health", response_model=HealthResponse)
def health(
    engine: DockerEngine = Depends(get_docker_engine),
) -> HealthResponse:
    try:
        available = engine.ping()
    except (DockerException, RequestException):
        logger.exception("Docker Engine health check failed")
        available = False
    settings = get_settings()
    return HealthResponse(
        status="healthy" if available else "degraded",
        application=settings.app_name,
        docker_engine="available" if available else "unavailable",
        scan_workers=settings.scan_workers,
    )


@router.get("/images", response_model=ImageListResponse)
def list_images(
    search: str | None = Query(default=None, max_length=200),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    images: list[ImageSummary] = Depends(get_local_images),
    local_store: LocalStore = Depends(get_local_store),
) -> ImageListResponse:
    latest_scans = local_store.latest_scans_by_image()
    findings_by_scan: dict[str, list[dict[str, Any]]] = {}
    for finding in local_store.read_state()["findings"]:
        if isinstance(finding, dict) and isinstance(finding.get("scan_id"), str):
            findings_by_scan.setdefault(finding["scan_id"], []).append(finding)
    if search:
        normalized_search = search.casefold()
        images = [
            image
            for image in images
            if normalized_search in image.image_id.casefold()
            or any(normalized_search in tag.casefold() for tag in image.repo_tags)
        ]

    total = len(images)
    page = images[offset : offset + limit]
    enriched: list[ImageSummary] = []
    for image in page:
        scan = latest_scans.get(image.image_id)
        if scan is None:
            enriched.append(image)
            continue
        score = (
            calculate_image_health_score(findings_by_scan.get(scan["id"], []))
            if scan["status"] == "completed"
            else None
        )
        enriched.append(_with_scan_state(image, scan, score))
    return ImageListResponse(images=enriched, total=total)


@router.get("/images/{image_id}", response_model=ImageSummary)
def get_image(
    image_id: str,
    engine: DockerEngine = Depends(get_docker_engine),
    local_store: LocalStore = Depends(get_local_store),
) -> ImageSummary:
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

    scan = local_store.latest_scans_by_image().get(image.image_id)
    if scan is None:
        return image
    findings = [
        finding
        for finding in local_store.read_state()["findings"]
        if isinstance(finding, dict) and finding.get("scan_id") == scan["id"]
    ]
    score = (
        calculate_image_health_score(findings)
        if scan["status"] == "completed"
        else None
    )
    return _with_scan_state(image, scan, score)
