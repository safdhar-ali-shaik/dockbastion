from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict


ScanStatus = Literal["not_scanned", "queued", "running", "completed", "failed"]


class ImageSummary(BaseModel):
    model_config = ConfigDict(frozen=True)

    image_id: str
    repo_tags: list[str]
    size_bytes: int
    created_at: datetime
    architecture: str | None = None
    operating_system: str | None = None
    scan_status: ScanStatus = "not_scanned"
    last_scanned_at: datetime | None = None
    vulnerability_count: int | None = None
    health_score: int | None = None


class ImageListResponse(BaseModel):
    images: list[ImageSummary]
    total: int


class HealthResponse(BaseModel):
    status: Literal["healthy", "degraded"]
    application: str
    docker_engine: Literal["available", "unavailable"]
    scan_workers: int
