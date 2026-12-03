"""User administration routes (profile is handled under /auth)."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_admin
from app.core.database import get_db
from app.core.exceptions import AuthorizationError, NotFoundError, ValidationError
from app.models.user import User
from app.schemas import UserResponse, UserRole, UserUpdate

router = APIRouter()


@router.get("", response_model=List[UserResponse])
@router.get("/", response_model=List[UserResponse], include_in_schema=False)
def list_users(
    role: str | None = Query(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> List[UserResponse]:
    if not user.is_admin:
        # Non-admins can only see themselves.
        return [UserResponse.model_validate(user)]
    stmt = select(User)
    if role:
        stmt = stmt.where(User.role == role)
    rows = db.execute(stmt.order_by(User.created_at)).scalars().all()
    return [UserResponse.model_validate(row) for row in rows]


@router.get("/{user_id}", response_model=UserResponse)
def get_user(user_id: int, current: User = Depends(get_current_user), db: Session = Depends(get_db)) -> UserResponse:
    if not current.is_admin and current.id != user_id:
        raise AuthorizationError("You can only view your own profile")
    target = db.get(User, user_id)
    if target is None:
        raise NotFoundError("User not found")
    return UserResponse.model_validate(target)


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    payload: UserUpdate,
    current: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> UserResponse:
    if not current.is_admin and current.id != user_id:
        raise AuthorizationError("You can only edit your own profile")
    target = db.get(User, user_id)
    if target is None:
        raise NotFoundError("User not found")

    data = payload.model_dump(exclude_unset=True)
    if "role" in data:
        if not current.is_admin:
            raise AuthorizationError("Only administrators may change roles")
        if data["role"] == UserRole.ADMIN.value and not current.is_admin:
            raise ValidationError("Cannot grant administrator role")
    for field, value in data.items():
        if isinstance(value, UserRole):
            value = value.value
        setattr(target, field, value)
    db.commit()
    db.refresh(target)
    return UserResponse.model_validate(target)


@router.delete("/{user_id}", status_code=204, response_class=Response)
def delete_user(user_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)) -> Response:
    if user_id == admin.id:
        raise ValidationError("You cannot delete your own account")
    target = db.get(User, user_id)
    if target is None:
        raise NotFoundError("User not found")
    db.delete(target)
    db.commit()
    return Response(status_code=204)
