"""Password hashing, JWT issuance/verification and API-key helpers."""

from __future__ import annotations

import logging
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional

from jose import JWTError, jwt
from passlib.context import CryptContext

from app.core.config import settings

logger = logging.getLogger(__name__)

# pbkdf2_sha256 is pure-python (no native build needed) and still OWASP-grade.
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return pwd_context.verify(plain_password, hashed_password)
    except (ValueError, TypeError):
        return False


def _encode(payload: Dict[str, Any], expires_delta: timedelta) -> str:
    to_encode = payload.copy()
    now = datetime.now(timezone.utc)
    to_encode.update({"iat": now, "exp": now + expires_delta})
    return jwt.encode(to_encode, settings.SECRET_KEY, algorithm=settings.ALGORITHM)


def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    delta = expires_delta or timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    return _encode({**data, "type": "access"}, delta)


def create_refresh_token(data: Dict[str, Any]) -> str:
    return _encode({**data, "type": "refresh"}, timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS))


def decode_token(token: str) -> Dict[str, Any]:
    """Decode a JWT or raise ``ValueError``."""
    try:
        payload = jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
    except JWTError as exc:  # signature/expiry/format
        logger.debug("JWT decode failed: %s", exc)
        raise ValueError("Invalid or expired token") from exc
    return payload


def decode_token_optional(token: str) -> Optional[Dict[str, Any]]:
    try:
        return decode_token(token)
    except ValueError:
        return None


def create_password_reset_token(email: str) -> str:
    return _encode({"sub": email, "type": "password_reset"}, timedelta(hours=1))


def verify_password_reset_token(token: str) -> Optional[str]:
    payload = decode_token_optional(token)
    if payload and payload.get("type") == "password_reset":
        return payload.get("sub")
    return None


def generate_api_key() -> str:
    return f"sc_{secrets.token_urlsafe(32)}"


def hash_api_key(api_key: str) -> str:
    return get_password_hash(api_key)
