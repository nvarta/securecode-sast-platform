"""Authentication routes: register, login, refresh, profile and API keys."""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, Form, Response
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin
from app.core.config import settings
from app.core.database import get_db
from app.core.exceptions import AuthenticationError, ConflictError, NotFoundError, ValidationError
from app.core.security import (
    create_access_token,
    create_refresh_token,
    decode_token,
    generate_api_key,
    get_password_hash,
    hash_api_key,
    verify_password,
)
from app.models.user import APIKey, User
from app.schemas import (
    APIKeyCreate,
    APIKeyResponse,
    PasswordChange,
    RefreshTokenRequest,
    Token,
    UserCreate,
    UserLogin,
    UserResponse,
    UserUpdate,
)

logger = logging.getLogger(__name__)
router = APIRouter()


def _issue_token(user: User) -> Token:
    access = create_access_token({"sub": str(user.id), "user_id": user.id, "role": user.role})
    return Token(
        access_token=access,
        token_type="bearer",
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user=UserResponse.model_validate(user),
    )


@router.post("/register", response_model=Token, status_code=201)
def register(payload: UserCreate, db: Session = Depends(get_db)) -> Token:
    existing = db.execute(
        select(User).where(or_(User.username == payload.username, User.email == payload.email))
    ).scalar_one_or_none()
    if existing:
        field = "username" if existing.username == payload.username else "email"
        raise ConflictError(f"An account with that {field} already exists")

    has_admin = db.execute(select(func.count(User.id)).where(User.role == "admin")).scalar() or 0
    role = payload.role.value
    if role == "admin" and has_admin:
        raise ValidationError("Administrator accounts must be created by an existing admin")

    user = User(
        username=payload.username,
        email=payload.email,
        full_name=payload.full_name,
        hashed_password=get_password_hash(payload.password),
        role=role,
        is_active=True,
        is_verified=not has_admin,  # first account is the bootstrap admin
    )
    if has_admin == 0:
        user.role = "admin"
        user.is_verified = True

    db.add(user)
    db.commit()
    db.refresh(user)
    logger.info("Registered user %s (role=%s)", user.username, user.role)
    return _issue_token(user)


@router.post("/token", response_model=Token, include_in_schema=False)
def token(
    form: OAuth2PasswordRequestForm = Depends(),
    db: Session = Depends(get_db),
) -> Token:
    """OAuth2 password flow (used by Swagger UI's Authorize button)."""
    return _authenticate(form.username, form.password, db)


@router.post("/login", response_model=Token)
def login(payload: UserLogin, db: Session = Depends(get_db)) -> Token:
    return _authenticate(payload.username, payload.password, db)


def _authenticate(username: str, password: str, db: Session) -> Token:
    user = db.execute(
        select(User).where(or_(User.username == username, User.email == username))
    ).scalar_one_or_none()
    if user is None or not verify_password(password, user.hashed_password):
        raise AuthenticationError("Incorrect username or password")
    if not user.is_active:
        raise AuthenticationError("Account is disabled")
    user.last_login = datetime.now(timezone.utc)
    db.commit()
    db.refresh(user)
    return _issue_token(user)


@router.post("/refresh", response_model=Token)
def refresh(payload: RefreshTokenRequest, db: Session = Depends(get_db)) -> Token:
    try:
        data = decode_token(payload.refresh_token)
    except ValueError as exc:
        raise AuthenticationError("Invalid refresh token") from exc
    if data.get("type") != "refresh":
        raise AuthenticationError("Refresh token required")
    user = db.get(User, int(data.get("user_id") or data.get("sub") or 0))
    if user is None or not user.is_active:
        raise AuthenticationError("User no longer exists")
    return _issue_token(user)


@router.get("/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(user)


@router.patch("/me", response_model=UserResponse)
def update_me(payload: UserUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> UserResponse:
    data = payload.model_dump(exclude_unset=True)
    if "email" in data and data["email"] != user.email:
        clash = db.execute(select(User).where(User.email == data["email"])).scalar_one_or_none()
        if clash:
            raise ConflictError("That email is already registered")
    for field, value in data.items():
        setattr(user, field, value)
    db.commit()
    db.refresh(user)
    return UserResponse.model_validate(user)


@router.post("/change-password", status_code=204, response_class=Response)
def change_password(payload: PasswordChange, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    if not verify_password(payload.current_password, user.hashed_password):
        raise AuthenticationError("Current password is incorrect")
    if payload.current_password == payload.new_password:
        raise ValidationError("New password must differ from the current password")
    user.hashed_password = get_password_hash(payload.new_password)
    db.commit()
    return Response(status_code=204)


# --------------------------------------------------------------------------- API keys
@router.get("/api-keys", response_model=List[APIKeyResponse])
def list_api_keys(user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> List[APIKeyResponse]:
    keys = db.execute(select(APIKey).where(APIKey.user_id == user.id).order_by(APIKey.created_at.desc())).scalars().all()
    return [APIKeyResponse.model_validate(k) for k in keys]


@router.post("/api-keys", response_model=APIKeyResponse, status_code=201)
def create_api_key(
    payload: APIKeyCreate, user: User = Depends(get_current_user), db: Session = Depends(get_db)
) -> APIKeyResponse:
    raw = generate_api_key()
    expires = (
        datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days
        else None
    )
    key = APIKey(
        name=payload.name,
        key_hash=hash_api_key(raw),
        prefix=raw[:8],
        user_id=user.id,
        expires_at=expires,
    )
    db.add(key)
    db.commit()
    db.refresh(key)
    response = APIKeyResponse.model_validate(key)
    response.key = raw  # shown exactly once
    return response


@router.delete("/api-keys/{key_id}", status_code=204, response_class=Response)
def revoke_api_key(key_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)) -> Response:
    key = db.get(APIKey, key_id)
    if key is None or key.user_id != user.id:
        raise NotFoundError("API key not found")
    db.delete(key)
    db.commit()
    return Response(status_code=204)
