"""Project, Scan, Vulnerability and ScanRule ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.core.database import Base
from app.models.base import new_uuid, utcnow


class Project(Base):
    __tablename__ = "projects"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    slug: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    description: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    default_branch: Mapped[str] = mapped_column(String(120), default="main", nullable=False)
    repository_url: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)
    language: Mapped[Optional[str]] = mapped_column(String(50), nullable=True)
    is_archived: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now(), nullable=False
    )

    owner: Mapped["User"] = relationship("User", back_populates="projects")
    scans: Mapped[List["Scan"]] = relationship("Scan", back_populates="project", cascade="all, delete-orphan")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Project(id={self.id}, name='{self.name}')>"


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_uuid)
    project_id: Mapped[Optional[int]] = mapped_column(
        ForeignKey("projects.id", ondelete="CASCADE"), nullable=True, index=True
    )
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False, index=True)
    scan_type: Mapped[str] = mapped_column(String(30), default="code_snippet", nullable=False)
    language: Mapped[str] = mapped_column(String(30), default="unknown", nullable=False)
    filename: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    source_key: Mapped[Optional[str]] = mapped_column(String(500), nullable=True)

    file_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    file_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    lines_scanned: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_seconds: Mapped[Optional[float]] = mapped_column(Float, nullable=True)

    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    scan_metadata: Mapped[Dict[str, Any]] = mapped_column("metadata", JSON, default=dict, nullable=False)

    user: Mapped["User"] = relationship("User", back_populates="scans")
    project: Mapped[Optional["Project"]] = relationship("Project", back_populates="scans")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan", order_by="Vulnerability.severity_rank"
    )

    @property
    def duration(self) -> Optional[float]:
        if self.started_at and self.completed_at:
            return (self.completed_at - self.started_at).total_seconds()
        return self.duration_seconds

    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for vuln in self.vulnerabilities:
            counts[vuln.severity] = counts.get(vuln.severity, 0) + 1
        return counts

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Scan(id='{self.id}', status='{self.status}', language='{self.language}')>"


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_uuid)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)

    rule_id: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    type: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    severity_rank: Mapped[int] = mapped_column(Integer, default=3, nullable=False)

    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)

    file_path: Mapped[str] = mapped_column(String(500), default="snippet", nullable=False)
    line_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    column_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    code_snippet: Mapped[str] = mapped_column(Text, default="", nullable=False)

    cwe_id: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    owasp_category: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    confidence: Mapped[float] = mapped_column(Float, default=0.8, nullable=False)
    detection_method: Mapped[str] = mapped_column(String(30), default="rule_based", nullable=False)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="vulnerabilities")

    def __repr__(self) -> str:  # pragma: no cover
        return f"<Vulnerability(id='{self.id}', type='{self.type}', severity='{self.severity}')>"


class ScanRule(Base):
    """Detection rule persisted for operator tuning (seeded from the engine)."""

    __tablename__ = "scan_rules"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    rule_key: Mapped[str] = mapped_column(String(30), unique=True, index=True, nullable=False)
    language: Mapped[str] = mapped_column(String(30), index=True, nullable=False)
    type: Mapped[str] = mapped_column(String(120), nullable=False)
    severity: Mapped[str] = mapped_column(String(20), nullable=False)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    recommendation: Mapped[str] = mapped_column(Text, nullable=False)
    pattern: Mapped[str] = mapped_column(Text, nullable=False)
    cwe_id: Mapped[Optional[str]] = mapped_column(String(30), nullable=True)
    owasp_category: Mapped[Optional[str]] = mapped_column(String(120), nullable=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), nullable=False)
