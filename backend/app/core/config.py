from functools import lru_cache
from pathlib import Path
from tempfile import gettempdir

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "DockBastion API"
    state_path: Path = Path("data/state.sqlite3")
    scan_retention_days: int = Field(default=30, ge=1, le=3650)
    docker_proxy_url: str = "http://docker-proxy:2375"
    docker_api_version: str = "1.41"
    docker_timeout_seconds: int = Field(default=5, ge=1)
    docker_archive_timeout_seconds: int = Field(default=300, ge=1)
    scan_workers: int = Field(default=5, ge=1, le=16)
    trivy_binary: str = "/usr/local/bin/trivy"
    trivy_cache_path: Path = Path("/var/cache/trivy")
    scan_work_path: Path = Path(gettempdir()) / "dockbastion-scans"
    scan_timeout_seconds: int = Field(default=3600, ge=1)
    log_level: str = "INFO"

    model_config = SettingsConfigDict(
        env_prefix="",
        env_file=".env",
        extra="ignore",
    )


@lru_cache
def get_settings() -> Settings:
    return Settings()
