"""Database models package - importing this registers every table."""

from app.models.scan import Project, Scan, ScanRule, Vulnerability  # noqa: F401
from app.models.user import APIKey, User  # noqa: F401

__all__ = ["User", "APIKey", "Project", "Scan", "Vulnerability", "ScanRule"]
