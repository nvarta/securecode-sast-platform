"""Typed application exceptions and FastAPI handlers producing stable JSON errors."""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger(__name__)


class SASTException(Exception):
    """Base error carrying a machine-readable code and HTTP status."""

    status_code = 400
    code = "SAST_ERROR"

    def __init__(self, message: str, code: Optional[str] = None, details: Any = None):
        self.message = message
        self.code = code or self.code
        self.details = details
        super().__init__(message)

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"error": self.code, "message": self.message, "type": "sast_error"}
        if self.details is not None:
            payload["details"] = self.details
        return payload


class AuthenticationError(SASTException):
    status_code = 401
    code = "AUTH_ERROR"

    def __init__(self, message: str = "Authentication failed"):
        super().__init__(message)


class AuthorizationError(SASTException):
    status_code = 403
    code = "AUTHZ_ERROR"

    def __init__(self, message: str = "Access denied"):
        super().__init__(message)


class NotFoundError(SASTException):
    status_code = 404
    code = "NOT_FOUND"

    def __init__(self, message: str = "Resource not found"):
        super().__init__(message)


class ConflictError(SASTException):
    status_code = 409
    code = "CONFLICT"

    def __init__(self, message: str = "Resource already exists"):
        super().__init__(message)


class ValidationError(SASTException):
    status_code = 422
    code = "VALIDATION_ERROR"

    def __init__(self, message: str = "Validation failed", details: Any = None):
        super().__init__(message, details=details)


class ScanError(SASTException):
    status_code = 422
    code = "SCAN_ERROR"

    def __init__(self, message: str = "Scan failed"):
        super().__init__(message)


class StorageError(SASTException):
    status_code = 500
    code = "STORAGE_ERROR"

    def __init__(self, message: str = "Storage operation failed"):
        super().__init__(message)


class RateLimitError(SASTException):
    status_code = 429
    code = "RATE_LIMITED"

    def __init__(self, message: str = "Too many requests"):
        super().__init__(message)


def setup_exception_handlers(app: FastAPI) -> None:
    @app.exception_handler(SASTException)
    async def _sast_handler(_request: Request, exc: SASTException):
        logger.warning("Application error %s: %s", exc.code, exc.message)
        return JSONResponse(status_code=exc.status_code, content=exc.to_dict())

    @app.exception_handler(RequestValidationError)
    async def _validation_handler(_request: Request, exc: RequestValidationError):
        errors = []
        for err in exc.errors():
            errors.append({
                "loc": [str(part) for part in err.get("loc", [])],
                "msg": err.get("msg", "invalid value"),
                "type": err.get("type", "value_error"),
            })
        return JSONResponse(
            status_code=422,
            content={
                "error": "VALIDATION_ERROR",
                "message": "Request validation failed",
                "details": errors,
                "type": "validation_error",
            },
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_handler(_request: Request, exc: StarletteHTTPException):
        detail = exc.detail if isinstance(exc.detail, str) else "HTTP error"
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": f"HTTP_{exc.status_code}", "message": detail, "type": "http_error"},
            headers=getattr(exc, "headers", None),
        )

    @app.exception_handler(Exception)
    async def _unhandled(_request: Request, exc: Exception):  # pragma: no cover - safety net
        logger.exception("Unhandled exception: %s", exc)
        return JSONResponse(
            status_code=500,
            content={
                "error": "INTERNAL_ERROR",
                "message": "An internal server error occurred",
                "type": "internal_error",
            },
        )
