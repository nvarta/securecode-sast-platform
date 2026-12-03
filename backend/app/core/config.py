"""
Application configuration.

All values can be overridden with environment variables or a local ``.env``
file (see ``.env.example``). The defaults are tuned for local development with
SQLite so the stack boots with zero external services; Docker Compose injects
PostgreSQL/Redis/MinIO settings instead.
"""

from __future__ import annotations

import json
import secrets
from functools import lru_cache
from typing import Any, List, Optional

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _as_list(value: Any) -> Any:
    """Accept JSON arrays, comma separated strings or real lists."""
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return []
        if raw.startswith("["):
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                pass
        return [part.strip() for part in raw.split(",") if part.strip()]
    return value


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "SecureCode Analytics Platform"
    APP_VERSION: str = "1.0.0"
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    API_V1_PREFIX: str = "/api/v1"
    SECRET_KEY: str = secrets.token_urlsafe(48)

    # Database - SQLite by default so `make backend` works with zero setup
    DATABASE_URL: str = "sqlite:///./data/sast.db"
    DATABASE_POOL_SIZE: int = 10
    DATABASE_MAX_OVERFLOW: int = 20
    DATABASE_ECHO: bool = False

    # Redis / Celery (optional - falls back to in-process execution)
    REDIS_URL: Optional[str] = None
    CELERY_ENABLED: bool = False

    # Object storage. `local` needs no services; `s3` talks to MinIO/AWS.
    STORAGE_BACKEND: str = "local"
    STORAGE_LOCAL_PATH: str = "./data/uploads"
    S3_ENDPOINT_URL: str = "http://localhost:9000"
    S3_ACCESS_KEY: str = "minioadmin"
    S3_SECRET_KEY: str = "minioadmin"
    S3_BUCKET_NAME: str = "sast-uploads"
    S3_REGION: str = "us-east-1"

    # ML service (optional - rule engine works without it)
    ML_SERVICE_URL: str = "http://localhost:8001"
    ML_ENABLED: bool = True
    ML_TIMEOUT_SECONDS: float = 2.5

    # JWT
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    ALGORITHM: str = "HS256"

    # CORS / hosts
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://localhost:8080",
    ]
    ALLOWED_HOSTS: List[str] = ["*"]

    # Rate limiting (in-memory token bucket)
    RATE_LIMIT_ENABLED: bool = True
    RATE_LIMIT_REQUESTS: int = 120
    RATE_LIMIT_PERIOD: int = 60

    # Uploads
    MAX_UPLOAD_SIZE: int = 10 * 1024 * 1024  # 10 MB
    MAX_CODE_SIZE: int = 1_000_000  # 1 MB of pasted source
    ALLOWED_EXTENSIONS: List[str] = [
        ".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".cpp", ".cc", ".c",
        ".cs", ".go", ".rb", ".php", ".swift", ".kt", ".scala", ".vb",
    ]

    # ML / scanning behaviour
    ASYNC_THRESHOLD_LINES: int = 2_000
    SCAN_TIMEOUT_SECONDS: int = 120

    # Monitoring (optional)
    SENTRY_DSN: Optional[str] = None
    PROMETHEUS_ENABLED: bool = True

    @field_validator("CORS_ORIGINS", "ALLOWED_HOSTS", "ALLOWED_EXTENSIONS", mode="before")
    @classmethod
    def _list_fields(cls, value: Any) -> Any:
        return _as_list(value)

    @field_validator("DATABASE_URL")
    @classmethod
    def _validate_database_url(cls, value: str) -> str:
        if not value.startswith(("postgresql://", "postgresql+psycopg2://", "sqlite://", "sqlite+aiosqlite://")):
            raise ValueError("DATABASE_URL must use postgresql:// or sqlite://")
        return value

    @field_validator("SECRET_KEY")
    @classmethod
    def _validate_secret_key(cls, value: str) -> str:
        if len(value) < 32:
            raise ValueError("SECRET_KEY must be at least 32 characters long")
        return value

    @field_validator("MAX_UPLOAD_SIZE")
    @classmethod
    def _validate_upload_size(cls, value: int) -> int:
        if value > 100 * 1024 * 1024:
            raise ValueError("MAX_UPLOAD_SIZE cannot exceed 100MB")
        return value

    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def is_production(self) -> bool:
        return self.ENVIRONMENT.lower() in {"production", "prod"}


@lru_cache()
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
