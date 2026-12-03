"""Shared FastAPI dependencies: current user resolution and role guards."""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, Header, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import decode_token
from app.models.user import User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token", auto_error=False)


def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
    authorization: Optional[str] = Header(default=None),
) -> User:
    raw_token = token
    if not raw_token and authorization and authorization.lower().startswith("bearer "):
        raw_token = authorization.split(" ", 1)[1].strip()

    if not raw_token:
        raise AuthenticationError("Missing bearer token")

    try:
        payload = decode_token(raw_token)
    except ValueError as exc:
        raise AuthenticationError(str(exc)) from exc

    if payload.get("type") != "access":
        raise AuthenticationError("Access token required")

    user_id = payload.get("user_id") or payload.get("sub")
    if user_id is None:
        raise AuthenticationError("Token missing subject")

    try:
        user = db.get(User, int(user_id))
    except (TypeError, ValueError):
        user = None

    if user is None:
        raise AuthenticationError("User no longer exists")
    if not user.is_active:
        raise AuthorizationError("Account is disabled")
    return user


def get_current_active_user(user: User = Depends(get_current_user)) -> User:
    if not user.is_active:
        raise AuthorizationError("Account is disabled")
    return user


def require_developer(user: User = Depends(get_current_user)) -> User:
    if not user.is_developer:
        raise AuthorizationError("Developer role required for this operation")
    return user


def require_admin(user: User = Depends(get_current_user)) -> User:
    if not user.is_admin:
        raise AuthorizationError("Administrator role required")
    return user
