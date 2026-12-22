import logging
from collections.abc import Iterator
from functools import lru_cache

from docker.errors import DockerException
from fastapi import Depends, HTTPException, Request
from requests.exceptions import RequestException

from app.core.config import get_settings
from app.schemas.images import ImageSummary
from app.services.docker_engine import (
    DockerEngine,
    DockerResponseError,
    create_docker_engine,
)
from app.services.ecr import ECRService
from app.services.scan_manager import ScanManager
from app.storage.local_store import LocalStore

logger = logging.getLogger(__name__)


@lru_cache
def get_local_store() -> LocalStore:
    settings = get_settings()
    return LocalStore(settings.state_path, settings.scan_retention_days)


def get_docker_engine() -> Iterator[DockerEngine]:
    engine = create_docker_engine(get_settings())
    try:
        yield engine
    finally:
        engine.close()


def get_local_images(
    engine: DockerEngine = Depends(get_docker_engine),
) -> list[ImageSummary]:
    try:
        return engine.list_images()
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


def get_local_image_ids(
    images: list[ImageSummary] = Depends(get_local_images),
) -> set[str]:
    return {image.image_id for image in images}


def get_scan_manager(request: Request) -> ScanManager:
    return request.app.state.scan_manager


def get_ecr_service() -> ECRService:
    return ECRService()
