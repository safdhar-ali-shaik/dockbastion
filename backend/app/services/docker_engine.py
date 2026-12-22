import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import docker
from docker.errors import DockerException, ImageNotFound

from app.core.config import Settings
from app.schemas.images import ImageSummary


_IMAGE_ID_PATTERN = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{64}$")


class InvalidImageIdentifier(ValueError):
    pass


class DockerResponseError(RuntimeError):
    pass


def canonical_image_id(image_id: str) -> str:
    if not _IMAGE_ID_PATTERN.fullmatch(image_id):
        raise InvalidImageIdentifier(
            "Image identifier must be a full 64-character hexadecimal image ID."
        )
    digest = image_id.removeprefix("sha256:").lower()
    return f"sha256:{digest}"


class DockerEngine:
    def __init__(self, settings: Settings) -> None:
        self._client = docker.DockerClient(
            base_url=settings.docker_proxy_url,
            version=settings.docker_api_version,
            timeout=settings.docker_timeout_seconds,
        )
        self._archive_client = docker.APIClient(
            base_url=settings.docker_proxy_url,
            version=settings.docker_api_version,
            timeout=settings.docker_archive_timeout_seconds,
        )

    def ping(self) -> bool:
        return bool(self._client.ping())

    def list_images(self) -> list[ImageSummary]:
        images = self._client.images.list(all=True)
        result: list[ImageSummary] = []
        for image in images:
            attrs: dict[str, Any] = image.attrs
            result.append(
                self._to_summary(
                    image_id=image.id,
                    repo_tags=attrs.get("RepoTags"),
                    size_bytes=attrs.get("Size"),
                    created_at=attrs.get("Created"),
                    architecture=attrs.get("Architecture"),
                    operating_system=attrs.get("Os"),
                )
            )
        return sorted(result, key=lambda item: (item.repo_tags, item.image_id))

    def get_image(self, image_id: str) -> ImageSummary:
        canonical_id = canonical_image_id(image_id)
        image = self._client.images.get(canonical_id)
        attrs: dict[str, Any] = image.attrs
        return self._to_summary(
            image_id=image.id,
            repo_tags=attrs.get("RepoTags"),
            size_bytes=attrs.get("Size"),
            created_at=attrs.get("Created"),
            architecture=attrs.get("Architecture"),
            operating_system=attrs.get("Os"),
        )

    def export_image(self, image_id: str, destination: Path) -> None:
        canonical_id = canonical_image_id(image_id)
        with destination.open("wb") as archive_file:
            for chunk in self._archive_client.get_image(canonical_id):
                archive_file.write(chunk)

    def close(self) -> None:
        self._client.close()
        self._archive_client.close()

    @staticmethod
    def _to_summary(
        *,
        image_id: str,
        repo_tags: list[str],
        size_bytes: object,
        created_at: object,
        architecture: str | None,
        operating_system: str | None,
    ) -> ImageSummary:
        try:
            canonical_id = canonical_image_id(image_id)
        except InvalidImageIdentifier as error:
            raise DockerResponseError(
                "Docker Engine returned an invalid image identifier."
            ) from error

        if (
            not isinstance(size_bytes, int)
            or isinstance(size_bytes, bool)
            or size_bytes < 0
        ):
            raise DockerResponseError("Docker Engine returned an invalid image size.")
        if repo_tags is None:
            repo_tags = []
        if not isinstance(repo_tags, list) or not all(
            isinstance(tag, str) for tag in repo_tags
        ):
            raise DockerResponseError("Docker Engine returned invalid image tags.")

        if isinstance(created_at, int) and not isinstance(created_at, bool):
            try:
                created_at_value = datetime.fromtimestamp(
                    created_at, tz=timezone.utc
                )
            except (OverflowError, OSError, ValueError) as error:
                raise DockerResponseError(
                    "Docker Engine returned an invalid image creation time."
                ) from error
        elif isinstance(created_at, str) and created_at:
            try:
                created_at_value = datetime.fromisoformat(
                    created_at.replace("Z", "+00:00")
                )
            except ValueError as error:
                raise DockerResponseError(
                    "Docker Engine returned an invalid image creation time."
                ) from error
        else:
            raise DockerResponseError(
                "Docker Engine omitted the image creation time."
            )

        if created_at_value.tzinfo is None:
            created_at_value = created_at_value.replace(tzinfo=timezone.utc)

        return ImageSummary(
            image_id=canonical_id,
            repo_tags=repo_tags,
            size_bytes=size_bytes,
            created_at=created_at_value,
            architecture=architecture,
            operating_system=operating_system,
        )


def create_docker_engine(settings: Settings) -> DockerEngine:
    return DockerEngine(settings)


__all__ = [
    "DockerEngine",
    "DockerException",
    "DockerResponseError",
    "ImageNotFound",
    "InvalidImageIdentifier",
    "canonical_image_id",
    "create_docker_engine",
]
