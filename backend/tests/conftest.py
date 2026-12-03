"""
Shared pytest fixtures.

The production default is SQLite on disk; tests swap in a single in-memory
SQLite database (StaticPool) so each run is isolated and fast.
"""

from __future__ import annotations

import os
import uuid

# Configure the app before importing it.
os.environ.setdefault("ENVIRONMENT", "test")
os.environ.setdefault("SECRET_KEY", "test-secret-key-that-is-long-enough-for-validation")
os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("ML_ENABLED", "false")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
os.environ.setdefault("STORAGE_LOCAL_PATH", "./data/test-uploads")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine, event  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402

from app.core import database  # noqa: E402
from app.core.database import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402

from pathlib import Path  # noqa: E402

# File-backed SQLite so the request session and the background scan thread use
# separate connections (an in-memory StaticPool would share one connection and
# deadlock). Kept inside the repo's .tmp so the sandbox never blocks it.
_TEST_DB = Path(__file__).resolve().parents[1] / ".tmp" / "test.db"


@pytest.fixture(scope="session")
def engine():
    _TEST_DB.parent.mkdir(parents=True, exist_ok=True)
    if _TEST_DB.exists():
        _TEST_DB.unlink()
    test_engine = create_engine(
        f"sqlite:///{_TEST_DB.as_posix()}",
        connect_args={"check_same_thread": False},
        future=True,
    )

    @event.listens_for(test_engine, "connect")
    def _pragmas(dbapi_connection, _record):  # pragma: no cover
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.close()

    return test_engine


@pytest.fixture(scope="session", autouse=True)
def _wire_database(engine):
    database.engine = engine
    database.SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)
    engine.dispose()
    if _TEST_DB.exists():
        _TEST_DB.unlink(missing_ok=True)


@pytest.fixture()
def db(engine):
    session = database.SessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client(db):
    def _override():
        yield db

    app.dependency_overrides[get_db] = _override
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()


@pytest.fixture()
def user_factory(client):
    created = []

    def _create(**overrides):
        suffix = uuid.uuid4().hex[:8]
        payload = {
            "username": f"user_{suffix}",
            "email": f"user_{suffix}@example.com",
            "password": "Str0ngPass!23",
            "full_name": "Test User",
        }
        payload.update(overrides)
        response = client.post("/api/v1/auth/register", json=payload)
        assert response.status_code == 201, response.text
        data = response.json()
        created.append(data)
        return data

    return _create


@pytest.fixture()
def auth_headers(user_factory, db):
    """Authenticated headers for a freshly created user promoted to admin."""
    from app.models.user import User

    data = user_factory()
    record = db.get(User, data["user"]["id"])
    record.role = "admin"
    db.commit()
    return {"Authorization": f"Bearer {data['access_token']}"}, data
