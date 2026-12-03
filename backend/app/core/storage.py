"""
Pluggable object storage.

``LocalStorage`` is the default so the platform runs with no external
services. ``S3Storage`` targets MinIO/AWS and is selected with
``STORAGE_BACKEND=s3``.
"""

from __future__ import annotations

import logging
import os
import shutil
import uuid
from pathlib import Path
from typing import Optional

from app.core.config import settings

logger = logging.getLogger(__name__)


class StorageBackend:
    """Very small object-storage contract used by the scan pipeline."""

    name = "base"

    def upload_file(self, content: bytes, key: str, metadata: Optional[dict] = None) -> str:  # pragma: no cover
        raise NotImplementedError

    def download_file(self, key: str) -> bytes:  # pragma: no cover
        raise NotImplementedError

    def delete_file(self, key: str) -> bool:  # pragma: no cover
        raise NotImplementedError

    def exists(self, key: str) -> bool:  # pragma: no cover
        raise NotImplementedError

    def presigned_url(self, key: str, expiration: int = 3600) -> Optional[str]:
        return None


class LocalStorage(StorageBackend):
    """Filesystem-backed storage rooted at ``STORAGE_LOCAL_PATH``."""

    name = "local"

    def __init__(self, root: Optional[str] = None):
        self.root = Path(root or settings.STORAGE_LOCAL_PATH).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        # Defend against path traversal from user-controlled names.
        candidate = (self.root / key.lstrip("/\\")).resolve()
        if self.root not in candidate.parents and candidate != self.root:
            raise ValueError("Invalid storage key")
        return candidate

    def upload_file(self, content: bytes, key: str, metadata: Optional[dict] = None) -> str:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        logger.info("Stored %s bytes at %s", len(content), key)
        return key

    def download_file(self, key: str) -> bytes:
        path = self._path(key)
        if not path.exists():
            raise FileNotFoundError(f"Object not found: {key}")
        return path.read_bytes()

    def delete_file(self, key: str) -> bool:
        path = self._path(key)
        try:
            path.unlink(missing_ok=True)
            return True
        except OSError as exc:  # pragma: no cover
            logger.error("Could not delete %s: %s", key, exc)
            return False

    def exists(self, key: str) -> bool:
        return self._path(key).exists()

    def presigned_url(self, key: str, expiration: int = 3600) -> Optional[str]:
        return None


class S3Storage(StorageBackend):
    """S3-compatible storage (MinIO, AWS S3, R2...)."""

    name = "s3"

    def __init__(self) -> None:
        import boto3  # imported lazily so local mode needs no boto3

        self.client = boto3.client(
            "s3",
            endpoint_url=settings.S3_ENDPOINT_URL,
            aws_access_key_id=settings.S3_ACCESS_KEY,
            aws_secret_access_key=settings.S3_SECRET_KEY,
            region_name=settings.S3_REGION,
        )
        self.bucket = settings.S3_BUCKET_NAME
        self._ensure_bucket()

    def _ensure_bucket(self) -> None:
        from botocore.exceptions import ClientError

        try:
            self.client.head_bucket(Bucket=self.bucket)
        except ClientError:
            try:
                self.client.create_bucket(Bucket=self.bucket)
                logger.info("Created bucket %s", self.bucket)
            except ClientError as exc:  # pragma: no cover
                logger.error("Could not create bucket: %s", exc)

    def upload_file(self, content: bytes, key: str, metadata: Optional[dict] = None) -> str:
        extra = {"Metadata": metadata} if metadata else {}
        self.client.put_object(Bucket=self.bucket, Key=key, Body=content, **extra)
        return key

    def download_file(self, key: str) -> bytes:
        obj = self.client.get_object(Bucket=self.bucket, Key=key)
        return obj["Body"].read()

    def delete_file(self, key: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self.client.delete_object(Bucket=self.bucket, Key=key)
            return True
        except ClientError:
            return False

    def exists(self, key: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self.client.head_object(Bucket=self.bucket, Key=key)
            return True
        except ClientError:
            return False

    def presigned_url(self, key: str, expiration: int = 3600) -> Optional[str]:
        return self.client.generate_presigned_url(
            "get_object",
            Params={"Bucket": self.bucket, "Key": key},
            ExpiresIn=expiration,
        )


_storage: Optional[StorageBackend] = None


def get_storage() -> StorageBackend:
    global _storage
    if _storage is None:
        backend = (settings.STORAGE_BACKEND or "local").lower()
        if backend == "s3":
            _storage = S3Storage()
        else:
            _storage = LocalStorage()
    return _storage


def build_key(filename: str) -> str:
    """Collision-free, traversal-safe object key for an upload."""
    safe = os.path.basename(filename or "upload").replace("\\", "_").replace("/", "_")
    return f"uploads/{uuid.uuid4().hex}/{safe}"


# Convenience import used by older modules: ``from app.core.storage import storage``
class _LazyStorage(StorageBackend):
    name = "lazy"

    def __getattr__(self, item):
        return getattr(get_storage(), item)


storage = _LazyStorage()
