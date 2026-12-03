"""Scanning routes: snippets, uploads, results, history and statistics."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, Response, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.database import get_db
from app.core.exceptions import NotFoundError, ScanError, ValidationError
from app.core.storage import build_key, get_storage
from app.models.scan import Scan, Vulnerability
from app.models.user import User
from app.schemas import (
    CodeAnalysisRequest,
    ScanListItem,
    ScanListResponse,
    ScanResponse,
    ScanResultResponse,
    ScanStatsResponse,
    ScanStatus,
    SUPPORTED_LANGUAGES,
    VulnerabilityResponse,
)
from app.services.rules import RULES
from app.services.scan_engine import detect_language
from app.services.scan_service import (
    create_scan,
    execute_scan,
    queue_scan,
    scan_to_result,
    user_stats,
)

logger = logging.getLogger(__name__)
router = APIRouter()

WAIT_TIMEOUT_SECONDS = 15.0
WAIT_INTERVAL_SECONDS = 0.05


def _owned_scan(db: Session, scan_id: str, user: User) -> Scan:
    scan = db.get(Scan, scan_id)
    if scan is None or (scan.user_id != user.id and not user.is_admin):
        raise NotFoundError("Scan not found")
    return scan


def _wait_for_completion(db: Session, scan_id: str, timeout: float = WAIT_TIMEOUT_SECONDS) -> Scan:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        db.expire_all()
        scan = db.get(Scan, scan_id)
        if scan and scan.status in {"completed", "failed", "cancelled"}:
            return scan
        time.sleep(WAIT_INTERVAL_SECONDS)
    db.expire_all()
    return db.get(Scan, scan_id)  # type: ignore[return-value]


# --------------------------------------------------------------------------- submissions
@router.post("/code", response_model=ScanResultResponse, status_code=201)
def scan_code(
    payload: CodeAnalysisRequest,
    wait: bool = Query(default=True, description="Block until the scan finishes (max 15s)"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResultResponse:
    scan = create_scan(
        db,
        user,
        scan_type="code_snippet",
        language=payload.language,
        filename=payload.filename,
        project_id=payload.project_id,
        file_size=len(payload.code.encode("utf-8")),
    )
    scan.scan_metadata = {**(scan.scan_metadata or {}), "code": payload.code}
    db.commit()

    mode = queue_scan(scan)

    if wait and mode == "in-process":
        scan = _wait_for_completion(db, scan.id)
    else:
        db.refresh(scan)

    if scan.status == "failed":
        raise ScanError(scan.error_message or "Scan failed")

    return ScanResultResponse(**scan_to_result(scan))


@router.post("/upload", response_model=ScanResultResponse, status_code=201)
def upload_file(
    file: UploadFile = File(..., description="Source file to analyse"),
    language: Optional[str] = Form(default=None),
    project_id: Optional[int] = Form(default=None),
    wait: bool = Query(default=True),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanResultResponse:
    filename = file.filename or "upload.txt"
    suffix = Path(filename).suffix.lower()
    if suffix and suffix not in settings.ALLOWED_EXTENSIONS:
        raise ValidationError(f"File extension '{suffix}' is not allowed")

    content = file.file.read()
    if len(content) == 0:
        raise ValidationError("Uploaded file is empty")
    if len(content) > settings.MAX_UPLOAD_SIZE:
        raise ValidationError(f"File exceeds the {settings.MAX_UPLOAD_SIZE // 1024 // 1024}MB limit")

    resolved_language = (language or detect_language(filename, content[:2000].decode("utf-8", "ignore"))).lower()
    if resolved_language not in SUPPORTED_LANGUAGES:
        raise ValidationError(f"Language '{resolved_language}' is not supported")

    key = build_key(filename)
    try:
        get_storage().upload_file(content, key, metadata={"original": filename})
    except Exception as exc:  # pragma: no cover - storage fault
        logger.exception("Upload failed")
        raise ScanError("Could not store the uploaded file") from exc

    scan = create_scan(
        db,
        user,
        scan_type="file_upload",
        language=resolved_language,
        filename=filename,
        project_id=project_id,
        file_size=len(content),
        source_key=key,
    )
    mode = queue_scan(scan)
    if wait and mode == "in-process":
        scan = _wait_for_completion(db, scan.id)
    else:
        db.refresh(scan)

    if scan.status == "failed":
        raise ScanError(scan.error_message or "Scan failed")
    return ScanResultResponse(**scan_to_result(scan))


# --------------------------------------------------------------------------- reads
@router.get("", response_model=ScanListResponse)
@router.get("/", response_model=ScanListResponse, include_in_schema=False)
def list_scans(
    page: int = Query(default=1, ge=1),
    per_page: int = Query(default=20, ge=1, le=100),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    language: Optional[str] = None,
    project_id: Optional[int] = None,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ScanListResponse:
    stmt = select(Scan).where(Scan.user_id == user.id)
    count_stmt = select(func.count(Scan.id)).where(Scan.user_id == user.id)
    if status_filter:
        stmt = stmt.where(Scan.status == status_filter)
        count_stmt = count_stmt.where(Scan.status == status_filter)
    if language:
        stmt = stmt.where(Scan.language == language.lower())
        count_stmt = count_stmt.where(Scan.language == language.lower())
    if project_id:
        stmt = stmt.where(Scan.project_id == project_id)
        count_stmt = count_stmt.where(Scan.project_id == project_id)

    total = db.execute(count_stmt).scalar() or 0
    pages = max(1, (total + per_page - 1) // per_page)
    rows = (
        db.execute(stmt.order_by(Scan.created_at.desc()).offset((page - 1) * per_page).limit(per_page))
        .scalars()
        .all()
    )

    items: List[ScanListItem] = []
    for scan in rows:
        counts = scan.severity_counts()
        items.append(
            ScanListItem(
                scan_id=scan.id,
                status=scan.status,
                scan_type=scan.scan_type,
                language=scan.language,
                filename=scan.filename,
                project_id=scan.project_id,
                created_at=scan.created_at,
                completed_at=scan.completed_at,
                duration_seconds=scan.duration,
                lines_scanned=scan.lines_scanned,
                findings=sum(counts.values()),
                critical=counts.get("critical", 0),
                high=counts.get("high", 0),
            )
        )

    return ScanListResponse(
        scans=items,
        total=total,
        page=page,
        per_page=per_page,
        pages=pages,
        has_next=page < pages,
        has_prev=page > 1,
    )


@router.get("/stats", response_model=ScanStatsResponse)
def stats(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> ScanStatsResponse:
    return ScanStatsResponse(**user_stats(db, user))


@router.get("/rules")
def list_rules(language: Optional[str] = None) -> dict:
    if language:
        rows = RULES.get(language.lower(), [])
        return {"language": language.lower(), "count": len(rows), "rules": rows}
    summary = {lang: len(items) for lang, items in RULES.items()}
    return {
        "count": sum(summary.values()),
        "by_language": summary,
        "languages": sorted(RULES),
    }


@router.get("/supported-languages")
def supported_languages() -> dict:
    return {"languages": SUPPORTED_LANGUAGES, "count": len(SUPPORTED_LANGUAGES)}


@router.get("/{scan_id}", response_model=ScanResultResponse)
def get_scan(scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> ScanResultResponse:
    scan = _owned_scan(db, scan_id, user)
    return ScanResultResponse(**scan_to_result(scan))


@router.get("/{scan_id}/status", response_model=ScanResponse)
def get_scan_status(
    scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> ScanResponse:
    scan = _owned_scan(db, scan_id, user)
    return ScanResponse(
        scan_id=scan.id,
        status=scan.status,
        message=scan.error_message or f"Scan is {scan.status}",
        created_at=scan.created_at,
    )


@router.get("/{scan_id}/vulnerabilities", response_model=List[VulnerabilityResponse])
def get_vulnerabilities(
    scan_id: str,
    severity: Optional[str] = Query(default=None, pattern="^(critical|high|medium|low|info)$"),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[VulnerabilityResponse]:
    scan = _owned_scan(db, scan_id, user)
    stmt = select(Vulnerability).where(Vulnerability.scan_id == scan.id)
    if severity:
        stmt = stmt.where(Vulnerability.severity == severity)
    rows = db.execute(stmt.order_by(Vulnerability.severity_rank.desc(), Vulnerability.line_number)).scalars().all()
    return [VulnerabilityResponse.model_validate(row) for row in rows]


@router.delete("/{scan_id}", status_code=204, response_class=Response)
def delete_scan(scan_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    scan = _owned_scan(db, scan_id, user)
    if scan.source_key:
        try:
            get_storage().delete_file(scan.source_key)
        except Exception:  # pragma: no cover - best effort
            logger.warning("Could not delete stored object %s", scan.source_key)
    db.delete(scan)
    db.commit()
    return Response(status_code=204)
