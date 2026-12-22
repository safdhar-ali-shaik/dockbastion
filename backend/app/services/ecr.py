import re

import boto3
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound

from app.schemas.scans import ECRImage, ECRRepository, ScanTarget


_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")


class ECRServiceError(RuntimeError):
    pass


class ECRService:
    def list_profiles(self) -> list[str]:
        try:
            return sorted(set(boto3.Session().available_profiles))
        except BotoCoreError as error:
            raise ECRServiceError("Could not read the configured AWS profiles.") from error

    def list_repositories(self, profile: str, region: str) -> list[ECRRepository]:
        session = self._session(profile, region)
        client = session.client("ecr")
        try:
            paginator = client.get_paginator("describe_repositories")
            repositories = [
                ECRRepository(name=item["repositoryName"], uri=item["repositoryUri"])
                for page in paginator.paginate()
                for item in page.get("repositories", [])
            ]
        except (BotoCoreError, ClientError) as error:
            raise self._service_error("list ECR repositories", error) from error
        return sorted(repositories, key=lambda item: item.name.casefold())

    def list_images(
        self,
        profile: str,
        region: str,
        repository: str,
    ) -> list[ECRImage]:
        session = self._session(profile, region)
        client = session.client("ecr")
        try:
            paginator = client.get_paginator("describe_images")
            details = [
                item
                for page in paginator.paginate(repositoryName=repository)
                for item in page.get("imageDetails", [])
                if isinstance(item.get("imageDigest"), str)
            ]
            repository_uri = client.describe_repositories(
                repositoryNames=[repository]
            )["repositories"][0]["repositoryUri"]
            account_id = repository_uri.split(".", 1)[0]
        except (BotoCoreError, ClientError, IndexError, KeyError) as error:
            raise self._service_error("list ECR images", error) from error

        images = []
        for item in details:
            digest = item["imageDigest"]
            if not _DIGEST_PATTERN.fullmatch(digest):
                continue
            image_ref = f"{repository_uri}@{digest}"
            image_id = f"ecr://{account_id}/{region}/{repository}@{digest}"
            images.append(
                ECRImage(
                    image_id=image_id,
                    digest=digest,
                    image_tags=sorted(item.get("imageTags") or []),
                    image_ref=image_ref,
                    size_bytes=max(0, int(item.get("imageSizeInBytes") or 0)),
                    pushed_at=item.get("imagePushedAt"),
                )
            )
        return sorted(
            images,
            key=lambda image: (
                image.pushed_at.timestamp() if image.pushed_at else 0,
                image.image_id,
            ),
            reverse=True,
        )

    def create_scan_target(
        self,
        profile: str,
        region: str,
        repository: str,
        digest: str,
    ) -> ScanTarget:
        if not _DIGEST_PATTERN.fullmatch(digest):
            raise ECRServiceError("Image digest must be a full sha256 digest.")
        session = self._session(profile, region)
        client = session.client("ecr")
        try:
            response = client.describe_images(
                repositoryName=repository,
                imageIds=[{"imageDigest": digest}],
            )
            image = response["imageDetails"][0]
            repository_uri = client.describe_repositories(
                repositoryNames=[repository]
            )["repositories"][0]["repositoryUri"]
        except (BotoCoreError, ClientError, IndexError, KeyError) as error:
            raise self._service_error("validate ECR image", error) from error

        account_id = repository_uri.split(".", 1)[0]
        image_ref = f"{repository_uri}@{digest}"
        return ScanTarget(
            image_id=f"ecr://{account_id}/{region}/{repository}@{digest}",
            source="ecr",
            image_tags=sorted(image.get("imageTags") or []),
            image_ref=image_ref,
            aws_profile=profile,
            region=region,
            account_id=account_id,
            repository=repository,
        )

    def _session(self, profile: str, region: str) -> boto3.Session:
        if profile not in self.list_profiles():
            raise ECRServiceError(f"AWS profile '{profile}' is not configured.")
        if not region or len(region) > 32:
            raise ECRServiceError("A valid AWS region is required.")
        try:
            return boto3.Session(profile_name=profile, region_name=region)
        except (BotoCoreError, ProfileNotFound) as error:
            raise ECRServiceError(f"Could not load AWS profile '{profile}'.") from error

    @staticmethod
    def _service_error(operation: str, error: Exception) -> ECRServiceError:
        if isinstance(error, ClientError):
            code = error.response.get("Error", {}).get("Code", "AWS error")
            if code in {"RepositoryNotFoundException", "ImageNotFoundException"}:
                return ECRServiceError(f"ECR resource not found while attempting to {operation}.")
            if code in {"AccessDeniedException", "AccessDenied"}:
                return ECRServiceError(
                    f"AWS denied permission to {operation}; check the selected profile's ECR read permissions."
                )
            return ECRServiceError(f"AWS could not {operation} ({code}).")
        return ECRServiceError(f"Could not {operation} using the selected AWS profile.")
