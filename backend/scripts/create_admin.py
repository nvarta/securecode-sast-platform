#!/usr/bin/env python3
"""
Create or inspect platform users without the API.

Usage:
    python scripts/create_admin.py default   # bootstrap admin / admin123 (dev only)
    python scripts/create_admin.py create    # interactive prompts
    python scripts/create_admin.py list
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from app.core.database import SessionLocal, create_tables  # noqa: E402
from app.core.security import get_password_hash  # noqa: E402
from app.models.user import User  # noqa: E402

DEFAULT_ADMIN = {
    "username": "admin",
    "email": "admin@sast-platform.local",
    "full_name": "Platform Administrator",
    "password": "admin123",
}


def _exists(db, username: str, email: str) -> bool:
    return (
        db.execute(select(User).where((User.username == username) | (User.email == email))).scalar_one_or_none()
        is not None
    )


def create_default_admin() -> int:
    create_tables()
    with SessionLocal() as db:
        if db.execute(select(User).where(User.role == "admin")).scalar_one_or_none():
            print("An administrator already exists - nothing to do.")
            return 0
        if _exists(db, DEFAULT_ADMIN["username"], DEFAULT_ADMIN["email"]):
            print("User 'admin' already exists but is not an admin; promote it manually.")
            return 1
        db.add(
            User(
                username=DEFAULT_ADMIN["username"],
                email=DEFAULT_ADMIN["email"],
                full_name=DEFAULT_ADMIN["full_name"],
                hashed_password=get_password_hash(DEFAULT_ADMIN["password"]),
                role="admin",
                is_active=True,
                is_verified=True,
            )
        )
        db.commit()
    print("Default admin created (development only):")
    print(f"  username: {DEFAULT_ADMIN['username']}")
    print(f"  password: {DEFAULT_ADMIN['password']}")
    print("  Change this password immediately in any shared environment.")
    return 0


def create_interactive_admin() -> int:
    create_tables()
    print("=== Create administrator ===")
    username = input("Username: ").strip()
    email = input("Email: ").strip()
    full_name = input("Full name (optional): ").strip() or None
    if not username or not email:
        print("Username and email are required.")
        return 1

    with SessionLocal() as db:
        if _exists(db, username, email):
            print("A user with that username or email already exists.")
            return 1
        while True:
            password = getpass.getpass("Password (min 8 chars): ")
            if len(password) < 8:
                print("Too short.")
                continue
            if getpass.getpass("Confirm password: ") != password:
                print("Passwords do not match.")
                continue
            break
        db.add(
            User(
                username=username,
                email=email,
                full_name=full_name,
                hashed_password=get_password_hash(password),
                role="admin",
                is_active=True,
                is_verified=True,
            )
        )
        db.commit()
    print(f"Administrator '{username}' created.")
    return 0


def list_users() -> int:
    create_tables()
    with SessionLocal() as db:
        users = db.execute(select(User).order_by(User.id)).scalars().all()
    if not users:
        print("No users found.")
        return 0
    print(f"{'ID':<5}{'USERNAME':<22}{'EMAIL':<38}{'ROLE':<12}ACTIVE")
    print("-" * 85)
    for user in users:
        print(f"{user.id:<5}{user.username:<22}{user.email:<38}{user.role:<12}{user.is_active}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command", nargs="?", default="default", choices=["default", "create", "list"]
    )
    args = parser.parse_args()
    return {"default": create_default_admin, "create": create_interactive_admin, "list": list_users}[args.command]()


if __name__ == "__main__":
    raise SystemExit(main())
