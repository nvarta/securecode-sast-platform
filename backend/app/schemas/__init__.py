"""Pydantic v2 schemas for the public API."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator


class UserRole(str, Enum):
    ADMIN = "admin"
    DEVELOPER = "developer"
    VIEWER = "viewer"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class VulnerabilitySeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class ScanType(str, Enum):
    FILE_UPLOAD = "file_upload"
    CODE_SNIPPET = "code_snippet"
    REPOSITORY = "repository"


SUPPORTED_LANGUAGES = [
    "python", "javascript", "typescript", "java", "cpp", "c", "csharp",
    "go", "ruby", "php", "swift", "kotlin", "scala", "vb",
]

_WEAK_PASSWORDS = {
    "password", "password1", "password123", "12345678", "qwerty123",
    "letmein1", "admin123", "changeme", "iloveyou1", "welcome1",
}


# --------------------------------------------------------------------------- auth
class UserBase(BaseModel):
    username: str = Field(min_length=3, max_length=50)
    email: EmailStr
    full_name: Optional[str] = Field(default=None, max_length=255)


class UserCreate(UserBase):
    password: str = Field(min_length=8, max_length=128)
    role: UserRole = UserRole.DEVELOPER

    @field_validator("username")
    @classmethod
    def _username_alnum(cls, value: str) -> str:
        if not value.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Username may only contain letters, digits, '-' and '_'")
        return value

    @field_validator("password")
    @classmethod
    def _password_strength(cls, value: str) -> str:
        if value.lower() in _WEAK_PASSWORDS:
            raise ValueError("Password is too common; choose something unique")
        if value.isdigit() or value.isalpha():
            raise ValueError("Password must mix letters, digits or symbols")
        return value


class UserLogin(BaseModel):
    username: str
    password: str


class UserUpdate(BaseModel):
    full_name: Optional[str] = None
    email: Optional[EmailStr] = None
    role: Optional[UserRole] = None
    is_active: Optional[bool] = None
    bio: Optional[str] = None
    company: Optional[str] = None
    location: Optional[str] = None
    website: Optional[str] = None


class PasswordChange(BaseModel):
    current_password: str
    new_password: str = Field(min_length=8, max_length=128)


class UserResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    username: str
    email: str
    full_name: Optional[str] = None
    role: str
    is_active: bool
    is_verified: bool
    created_at: Optional[datetime] = None
    last_login: Optional[datetime] = None

    @field_validator("role", mode="before")
    @classmethod
    def _role_value(cls, value: Any) -> str:
        return value.value if isinstance(value, UserRole) else str(value)


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    user: UserResponse


class TokenData(BaseModel):
    username: Optional[str] = None
    user_id: Optional[int] = None
    role: Optional[str] = None


class RefreshTokenRequest(BaseModel):
    refresh_token: str


class APIKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    expires_in_days: Optional[int] = Field(default=30, ge=1, le=3650)


class APIKeyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    prefix: str
    created_at: Optional[datetime] = None
    expires_at: Optional[datetime] = None
    is_active: bool
    key: Optional[str] = None  # only returned once, at creation time


# --------------------------------------------------------------------------- scans
class CodeAnalysisRequest(BaseModel):
    code: str = Field(min_length=1)
    language: str = "python"
    filename: Optional[str] = None
    project_id: Optional[int] = None

    @field_validator("code")
    @classmethod
    def _code_size(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Code cannot be empty")
        if len(value) > 1_000_000:
            raise ValueError("Code size exceeds 1MB limit")
        return value

    @field_validator("language")
    @classmethod
    def _language(cls, value: str) -> str:
        normalised = value.lower().strip()
        aliases = {
            "js": "javascript", "jsx": "javascript", "ts": "typescript", "tsx": "typescript",
            "py": "python", "c++": "cpp", "cs": "csharp", "c#": "csharp", "golang": "go",
            "rb": "ruby", "kt": "kotlin", "vb.net": "vb",
        }
        normalised = aliases.get(normalised, normalised)
        if normalised not in SUPPORTED_LANGUAGES:
            raise ValueError(f"Language '{value}' is not supported")
        return normalised


class FileUploadRequest(BaseModel):
    language: Optional[str] = None
    project_id: Optional[int] = None


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    scan_id: str
    status: ScanStatus
    message: str = "Scan queued"
    created_at: datetime

    @classmethod
    def from_scan(cls, scan, message: str = "Scan queued") -> "ScanResponse":
        return cls(scan_id=scan.id, status=scan.status, message=message, created_at=scan.created_at)


class VulnerabilityResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    type: str
    severity: VulnerabilitySeverity
    title: str
    description: str
    file_path: str
    line_number: int
    column_number: Optional[int] = None
    code_snippet: str = ""
    recommendation: str
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    confidence: float = 0.8
    rule_id: Optional[str] = None
    detection_method: str = "rule_based"


class ScanResultResponse(BaseModel):
    scan_id: str
    status: ScanStatus
    scan_type: ScanType
    language: str
    filename: Optional[str] = None
    project_id: Optional[int] = None
    created_at: datetime
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    file_count: int = 1
    lines_scanned: int = 0
    vulnerabilities: List[VulnerabilityResponse] = []
    summary: Dict[str, int] = {}
    metadata: Dict[str, Any] = {}


class ScanListItem(BaseModel):
    scan_id: str
    status: ScanStatus
    scan_type: ScanType
    language: str
    filename: Optional[str] = None
    project_id: Optional[int] = None
    created_at: datetime
    completed_at: Optional[datetime] = None
    duration_seconds: Optional[float] = None
    lines_scanned: int = 0
    findings: int = 0
    critical: int = 0
    high: int = 0


class ScanListResponse(BaseModel):
    scans: List[ScanListItem]
    total: int
    page: int
    per_page: int
    pages: int
    has_next: bool
    has_prev: bool


class SeverityBreakdown(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    info: int = 0


class ScanStatsResponse(BaseModel):
    total_scans: int
    completed_scans: int
    running_scans: int
    failed_scans: int
    total_vulnerabilities: int
    severity: SeverityBreakdown
    languages_scanned: List[str]
    avg_scan_time_seconds: float
    lines_scanned: int


# --------------------------------------------------------------------------- projects
class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    description: Optional[str] = Field(default=None, max_length=2000)
    repository_url: Optional[str] = None
    language: Optional[str] = None
    default_branch: str = "main"


class ProjectUpdate(BaseModel):
    name: Optional[str] = Field(default=None, min_length=1, max_length=120)
    description: Optional[str] = None
    repository_url: Optional[str] = None
    language: Optional[str] = None
    default_branch: Optional[str] = None
    is_archived: Optional[bool] = None


class ProjectResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: str
    description: Optional[str] = None
    repository_url: Optional[str] = None
    language: Optional[str] = None
    default_branch: str
    is_archived: bool
    owner_id: int
    created_at: datetime
    scan_count: int = 0
    vulnerability_count: int = 0


# --------------------------------------------------------------------------- misc
class WebSocketMessage(BaseModel):
    type: str
    scan_id: Optional[str] = None
    data: Dict[str, Any] = {}


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    environment: str
    database: str = "ok"
    storage: str = "ok"
    ml_service: str = "unknown"
