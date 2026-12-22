from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


ScanStatus = Literal["queued", "running", "completed", "failed"]


class ScanRecord(BaseModel):
    id: str
    image_id: str
    image_tags: list[str] = Field(default_factory=list)
    status: ScanStatus
    started_at: datetime
    finished_at: datetime | None = None
    duration_ms: int | None = Field(default=None, ge=0)
    vulnerability_count: int | None = Field(default=None, ge=0)
    error: str | None = None


class VulnerabilityFinding(BaseModel):
    scan_id: str
    image_id: str
    target: str
    cve_id: str
    title: str
    severity: str
    package_name: str
    installed_version: str
    fixed_version: str | None = None
    cvss_score: float | None = Field(default=None, ge=0, le=10)
    description: str
    references: list[str] = Field(default_factory=list)


class ScanSubmission(BaseModel):
    scan_id: str
    image_id: str
    status: ScanStatus


class ScanHistoryResponse(BaseModel):
    scans: list[ScanRecord]
    total: int


class ScanAllResponse(BaseModel):
    queued: list[ScanSubmission]
    total_images: int
    skipped: int


class VulnerabilityListResponse(BaseModel):
    findings: list[VulnerabilityFinding]
    total: int


MonitoringEventType = Literal[
    "image_discovered",
    "image_removed",
    "image_tags_changed",
    "findings_changed",
]


class MonitoringEvent(BaseModel):
    id: str
    event_type: MonitoringEventType
    image_id: str
    image_tags: list[str] = Field(default_factory=list)
    occurred_at: datetime
    message: str
    previous_count: int | None = Field(default=None, ge=0)
    current_count: int | None = Field(default=None, ge=0)
    added_count: int | None = Field(default=None, ge=0)
    removed_count: int | None = Field(default=None, ge=0)


class MonitoringEventListResponse(BaseModel):
    events: list[MonitoringEvent]
    total: int
    images_monitored: int
    last_checked_at: datetime | None = None
