import logging

from docker.errors import DockerException
from fastapi import APIRouter, Depends, HTTPException, Query
from requests.exceptions import RequestException

from app.api.dependencies import get_docker_engine, get_local_store
from app.schemas.scans import MonitoringEvent, MonitoringEventListResponse
from app.services.docker_engine import DockerEngine, DockerResponseError
from app.storage.local_store import LocalStore


logger = logging.getLogger(__name__)
monitoring_router = APIRouter(prefix="/api/v1")


@monitoring_router.get(
    "/monitoring/events",
    response_model=MonitoringEventListResponse,
)
def list_monitoring_events(
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
    engine: DockerEngine = Depends(get_docker_engine),
    local_store: LocalStore = Depends(get_local_store),
) -> MonitoringEventListResponse:
    try:
        images = engine.list_images()
    except DockerResponseError as error:
        logger.exception("Docker Engine returned invalid metadata during monitoring")
        raise HTTPException(
            status_code=502,
            detail="Docker Engine returned invalid image metadata.",
        ) from error
    except (DockerException, RequestException) as error:
        logger.exception("Docker image discovery failed during monitoring")
        raise HTTPException(
            status_code=503,
            detail="Docker Engine is unavailable or denied image discovery.",
        ) from error

    snapshot = local_store.observe_images(
        [
            {"image_id": image.image_id, "repo_tags": image.repo_tags}
            for image in images
        ]
    )
    events = [
        MonitoringEvent.model_validate(event)
        for event in snapshot["events"]
        if isinstance(event, dict)
    ]
    events.sort(
        key=lambda event: (event.occurred_at, event.id),
        reverse=True,
    )
    return MonitoringEventListResponse(
        events=events[offset : offset + limit],
        total=len(events),
        images_monitored=snapshot["images_monitored"],
        last_checked_at=snapshot["last_checked_at"],
    )
