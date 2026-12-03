"""
Celery application for asynchronous scanning.

Celery/Redis are optional: when ``CELERY_ENABLED`` is false (the default for
local development) the API executes scans in a background thread instead.
"""

from __future__ import annotations

import logging
from typing import Optional

from app.core.config import settings

logger = logging.getLogger(__name__)

celery_app = None

if settings.CELERY_ENABLED and settings.REDIS_URL:
    try:
        from celery import Celery

        celery_app = Celery(
            "sast_worker",
            broker=settings.REDIS_URL,
            backend=settings.REDIS_URL,
            include=["app.services.scan_service"],
        )
        celery_app.conf.update(
            task_serializer="json",
            accept_content=["json"],
            result_serializer="json",
            timezone="UTC",
            enable_utc=True,
            task_track_started=True,
            task_time_limit=30 * 60,
            task_soft_time_limit=25 * 60,
            worker_prefetch_multiplier=1,
            worker_max_tasks_per_child=1000,
            result_expires=3600,
            task_routes={
                "app.services.scan_service.scan_code_task": {"queue": "scan_queue"},
                "app.services.scan_service.analyze_file_task": {"queue": "analysis_queue"},
            },
        )
        celery_app.autodiscover_tasks(["app.services"])
        logger.info("Celery enabled with broker %s", settings.REDIS_URL)
    except Exception as exc:  # pragma: no cover - celery is optional
        logger.warning("Celery unavailable (%s); using in-process execution", exc)
        celery_app = None
else:
    logger.info("Celery disabled; scans run in-process")


def enqueue(task_name: str, *args, **kwargs) -> bool:
    """Send a task to Celery if configured. Returns False when not queued."""
    if celery_app is None:
        return False
    try:
        celery_app.send_task(task_name, args=list(args), kwargs=kwargs)
        return True
    except Exception as exc:  # pragma: no cover
        logger.error("Unable to enqueue %s: %s", task_name, exc)
        return False


def health() -> dict:
    if celery_app is None:
        return {"enabled": False, "mode": "in-process"}
    try:
        celery_app.control.ping(timeout=0.5)
        return {"enabled": True, "mode": "celery", "broker": settings.REDIS_URL}
    except Exception:  # pragma: no cover
        return {"enabled": True, "mode": "celery", "broker": settings.REDIS_URL, "workers": "unknown"}
