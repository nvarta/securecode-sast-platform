"""Structured-looking logging setup shared by the API and workers."""

from __future__ import annotations

import logging
import sys

from app.core.config import settings


def configure_logging(level: str | None = None) -> None:
    resolved = level or ("DEBUG" if settings.DEBUG else "INFO")
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(
        logging.Formatter(
            fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%S",
        )
    )
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(resolved)
    # Quiet noisy third-party loggers in development
    for noisy in ("urllib3", "botocore", "boto3", "multipart"):
        logging.getLogger(noisy).setLevel(logging.WARNING)
