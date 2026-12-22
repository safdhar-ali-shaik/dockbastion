from functools import lru_cache
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "DockBastion API"
    state_path: Path = Path("data/state.json")
    docker_proxy_url: str = "http://docker-proxy:2375"
    docker_api_version: str = "1.41"
    docker_timeout_seconds: int = Field(default=5, ge=1)
    docker_archive_timeout_seconds: int = Field(default=300, ge=1)
    trivy_binary: str = "/usr/local/bin/trivy"
    trivy_cache_path: Path = Path("/var/cache/trivy")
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
