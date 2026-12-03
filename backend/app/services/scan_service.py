"""
Scan orchestration: create, execute, persist and broadcast scans.

Execution is dual-mode:
* celery (``CELERY_ENABLED=true`` + Redis) - the API only enqueues a task.
* in-process - a daemon thread runs the scan so the HTTP request stays fast
  and the client can poll/websocket for the result.
"""

from __future__ import annotations

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core import database as db_module
from app.core.config import settings
from app.core.exceptions import ScanError, ValidationError
from app.core.storage import get_storage
from app.models.scan import Scan, Vulnerability
from app.models.user import User
from app.schemas import SUPPORTED_LANGUAGES, ScanType
from app.services.rules import SEVERITY_RANK
from app.services.scan_engine import ScanEngine, detect_language

logger = logging.getLogger(__name__)

_engine: Optional[ScanEngine] = None


def get_engine() -> ScanEngine:
    global _engine
    if _engine is None:
        _engine = ScanEngine()
    return _engine


# --------------------------------------------------------------------------- helpers
def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


async def _broadcast(scan_id: str, event: str, payload: Dict[str, Any]) -> None:
    """Best-effort websocket fan-out; never lets transport errors break a scan."""
    try:
        from app.api.v1.websocket import manager

        await manager.broadcast({"type": event, "scan_id": scan_id, "data": payload})
    except Exception as exc:  # pragma: no cover - transport is optional
        logger.debug("Websocket broadcast skipped: %s", exc)


def publish_sync(scan_id: str, event: str, payload: Dict[str, Any]) -> None:
    try:
        import asyncio

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None
        if loop and loop.is_running():
            loop.create_task(_broadcast(scan_id, event, payload))
        else:
            asyncio.run(_broadcast(scan_id, event, payload))
    except Exception as exc:  # pragma: no cover
        logger.debug("Unable to publish scan event: %s", exc)


# --------------------------------------------------------------------------- creation
def create_scan(
    db: Session,
    user: User,
    *,
    scan_type: str,
    language: Optional[str],
    filename: Optional[str],
    project_id: Optional[int] = None,
    file_size: int = 0,
    source_key: Optional[str] = None,
) -> Scan:
    if language:
        language = language.lower().strip()
        if language not in SUPPORTED_LANGUAGES:
            raise ValidationError(f"Language '{language}' is not supported")

    scan = Scan(
        user_id=user.id,
        project_id=project_id,
        status="pending",
        scan_type=scan_type,
        language=language or "unknown",
        filename=filename,
        source_key=source_key,
        file_size=file_size,
        file_count=1,
        scan_metadata={"engine": "hybrid", "queued_at": _utcnow().isoformat()},
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    logger.info("Created scan %s for user %s", scan.id, user.username)
    return scan


def queue_scan(scan: Scan) -> str:
    """Dispatch a pending scan; returns the execution mode."""
    from app.core import celery as celery_bridge

    if celery_bridge.enqueue("app.services.scan_service.execute_scan", scan.id):
        return "celery"

    thread = threading.Thread(target=_run_in_thread, args=(scan.id,), name=f"scan-{scan.id}", daemon=True)
    thread.start()
    return "in-process"


def _run_in_thread(scan_id: str) -> None:
    db = db_module.SessionLocal()
    try:
        execute_scan(db, scan_id)
    except Exception:
        logger.exception("Background scan %s failed", scan_id)
    finally:
        db.close()


# --------------------------------------------------------------------------- execution
def execute_scan(db: Session, scan_id: str) -> None:
    scan = db.get(Scan, scan_id)
    if scan is None:
        logger.error("Scan %s not found", scan_id)
        return
    if scan.status in {"completed", "running"}:
        return

    scan.status = "running"
    scan.started_at = _utcnow()
    db.commit()
    publish_sync(scan_id, "scan.started", {"status": "running"})

    try:
        if scan.scan_type == ScanType.FILE_UPLOAD.value:
            code = _load_source(scan)
        else:
            code = (scan.scan_metadata or {}).get("code", "")
            if not code:
                raise ScanError("No source attached to this scan")

        report = get_engine().scan(
            code,
            language=scan.language if scan.language != "unknown" else None,
            filename=scan.filename,
        )

        for finding in report.findings:
            db.add(
                Vulnerability(
                    scan_id=scan.id,
                    rule_id=finding.rule_id,
                    type=finding.type,
                    severity=finding.severity,
                    severity_rank=SEVERITY_RANK.get(finding.severity, 0),
                    title=finding.title,
                    description=finding.description,
                    recommendation=finding.recommendation,
                    file_path=finding.file_path,
                    line_number=finding.line_number,
                    column_number=finding.column_number,
                    code_snippet=finding.code_snippet,
                    cwe_id=finding.cwe_id,
                    owasp_category=finding.owasp_category,
                    confidence=finding.confidence,
                    detection_method=finding.detection_method,
                )
            )

        summary = report.severity_summary()
        metadata = dict(scan.scan_metadata or {})
        metadata.pop("code", None)  # never persist raw source in metadata
        metadata.update(report.metadata)
        metadata.update({"summary": summary, "duration_ms": report.duration_ms})

        scan.language = report.language
        scan.lines_scanned = report.lines_scanned
        scan.status = "completed"
        scan.completed_at = _utcnow()
        scan.duration_seconds = round((scan.completed_at - scan.started_at).total_seconds(), 3)
        scan.scan_metadata = metadata
        db.commit()

        logger.info(
            "Scan %s completed: %s findings in %.1fms", scan_id, len(report.findings), report.duration_ms
        )
        publish_sync(
            scan_id,
            "scan.completed",
            {"status": "completed", "summary": summary, "findings": len(report.findings)},
        )

    except Exception as exc:
        logger.exception("Scan %s failed", scan_id)
        db.rollback()
        scan = db.get(Scan, scan_id)
        if scan:
            scan.status = "failed"
            scan.error_message = str(exc)[:2000]
            scan.completed_at = _utcnow()
            db.commit()
        publish_sync(scan_id, "scan.failed", {"status": "failed", "error": str(exc)[:500]})
        raise


def _load_source(scan: Scan) -> str:
    if not scan.source_key:
        raise ScanError("Uploaded file reference missing")
    try:
        raw = get_storage().download_file(scan.source_key)
    except FileNotFoundError as exc:
        raise ScanError("Uploaded file has expired or was removed") from exc
    return raw.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- rollups
def scan_to_result(scan: Scan) -> Dict[str, Any]:
    vulnerabilities = sorted(
        scan.vulnerabilities,
        key=lambda v: (-int(getattr(v, "severity_rank", 0) or 0), v.line_number),
    )
    return {
        "scan_id": scan.id,
        "status": scan.status,
        "scan_type": scan.scan_type,
        "language": scan.language,
        "filename": scan.filename,
        "project_id": scan.project_id,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "duration_seconds": scan.duration,
        "file_count": scan.file_count,
        "lines_scanned": scan.lines_scanned,
        "vulnerabilities": vulnerabilities,
        "summary": scan.severity_counts(),
        "metadata": {
            k: v for k, v in (scan.scan_metadata or {}).items() if k != "code"
        },
    }


def user_stats(db: Session, user: User) -> Dict[str, Any]:
    base = select(Scan).where(Scan.user_id == user.id)
    scans: List[Scan] = list(db.execute(base).scalars().all())
    total = len(scans)
    completed = [s for s in scans if s.status == "completed"]
    running = [s for s in scans if s.status == "running"]
    failed = [s for s in scans if s.status == "failed"]

    severity = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    total_vulns = 0
    lines = 0
    languages = set()
    durations = []

    for scan in scans:
        lines += scan.lines_scanned or 0
        if scan.language and scan.language != "unknown":
            languages.add(scan.language)
        if scan.duration_seconds:
            durations.append(scan.duration_seconds)
        for vuln in scan.vulnerabilities:
            total_vulns += 1
            severity[vuln.severity] = severity.get(vuln.severity, 0) + 1

    avg = round(sum(durations) / len(durations), 2) if durations else 0.0
    return {
        "total_scans": total,
        "completed_scans": len(completed),
        "running_scans": len(running),
        "failed_scans": len(failed),
        "total_vulnerabilities": total_vulns,
        "severity": severity,
        "languages_scanned": sorted(languages),
        "avg_scan_time_seconds": avg,
        "lines_scanned": lines,
    }


# --------------------------------------------------------------------------- celery tasks
# The same callable doubles as the Celery task body so ``enqueue`` can address
# ``app.services.scan_service.execute_scan`` in both execution modes.
scan_task = None

try:  # pragma: no cover - exercised only with Celery installed/configured
    from app.core.celery import celery_app

    if celery_app is not None:

        def _celery_body(scan_id: str):
            db = db_module.SessionLocal()
            try:
                execute_scan(db, scan_id)
                return {"scan_id": scan_id, "status": "completed"}
            finally:
                db.close()

        scan_task = celery_app.task(name="app.services.scan_service.execute_scan")(_celery_body)

except Exception:  # pragma: no cover
    scan_task = None
