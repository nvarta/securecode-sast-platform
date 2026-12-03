#!/usr/bin/env python3
"""
Seed the platform with a demo user, project and a handful of scans so the
dashboard has data on first launch.

    python scripts/seed_demo.py
    python scripts/seed_demo.py --reset   # drop and recreate demo rows
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sqlalchemy import select  # noqa: E402

from app.core.database import SessionLocal, create_tables  # noqa: E402
from app.core.security import get_password_hash  # noqa: E402
from app.models.scan import Project, Scan, Vulnerability  # noqa: E402
from app.models.user import User  # noqa: E402
from app.services.scan_service import execute_scan  # noqa: E402

DEMO_EMAIL = "demo@securecode.dev"
DEMO_PASSWORD = "Demo!Pass123"

SAMPLES = {
    "python": (
        "api/users.py",
        """import os
import sqlite3
import random
import pickle

DB_PATH = "users.db"


def get_user(username):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % username)
    return cursor.fetchone()


def run_report(path):
    os.system("pandas-profiling " + path)
    token = random.random()
    return token


def load_session(blob):
    return pickle.loads(blob)


API_KEY = "sk_live_51H8xQ2example"
""",
    ),
    "javascript": (
        "web/render.js",
        """export function render(el, userInput) {
  el.innerHTML = "<h1>" + userInput + "</h1>";
  const result = eval(userInput);
  return result;
}

const API_KEY = "AIzaSyD-example-key-1234567890";
""",
    ),
    "go": (
        "svc/report.go",
        """package main

import (
	"fmt"
	"os/exec"
)

func runReport(path string) {
	cmd := exec.Command("sh", "-c", "pandas "+path)
	out, _ := cmd.Output()
	fmt.Println(string(out))
}
""",
    ),
}


def seed(reset: bool = False) -> int:
    create_tables()
    with SessionLocal() as db:
        user = db.execute(select(User).where(User.email == DEMO_EMAIL)).scalar_one_or_none()
        if user is None:
            user = User(
                username="demo",
                email=DEMO_EMAIL,
                full_name="Demo User",
                hashed_password=get_password_hash(DEMO_PASSWORD),
                role="developer",
                is_active=True,
                is_verified=True,
            )
            db.add(user)
            db.commit()
            db.refresh(user)
            print(f"Created demo user: {DEMO_EMAIL} / {DEMO_PASSWORD}")
        else:
            print(f"Demo user already exists: {DEMO_EMAIL}")

        project = db.execute(
            select(Project).where(Project.owner_id == user.id, Project.slug == "demo-app")
        ).scalar_one_or_none()
        if project is None:
            project = Project(
                name="Demo Application",
                slug="demo-app",
                description="Sample project used by the dashboard walkthrough.",
                owner_id=user.id,
                language="python",
            )
            db.add(project)
            db.commit()
            db.refresh(project)
            print("Created demo project")

        if reset:
            for scan in db.execute(select(Scan).where(Scan.user_id == user.id, Scan.project_id == project.id)).scalars():
                db.delete(scan)
            db.commit()

        existing = db.execute(select(Scan).where(Scan.project_id == project.id)).scalars().all()
        if existing:
            print(f"{len(existing)} scans already exist - skipping sample scans")
            return 0

        import json

        for language, (filename, code) in SAMPLES.items():
            scan = Scan(
                user_id=user.id,
                project_id=project.id,
                status="pending",
                scan_type="code_snippet",
                language=language,
                filename=filename,
                file_size=len(code.encode()),
                scan_metadata={"engine": "hybrid", "code": code},
            )
            db.add(scan)
            db.commit()
            db.refresh(scan)
            execute_scan(db, scan.id)
            db.refresh(scan)
            print(f"Scan {scan.id[:8]} ({language}) -> {len(scan.vulnerabilities)} findings")

        total = (
            db.execute(select(Vulnerability).join(Scan).where(Scan.project_id == project.id)).scalars().all()
        )
        print(f"Seeded {len(total)} findings across {len(SAMPLES)} scans")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reset", action="store_true", help="delete existing demo scans first")
    args = parser.parse_args()
    return seed(reset=args.reset)


if __name__ == "__main__":
    raise SystemExit(main())
