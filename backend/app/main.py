"""
SecureCode Analytics Platform - FastAPI application entry point.

Run locally:
    uvicorn app.main:app --reload --port 8000
API docs: http://localhost:8000/api/docs
"""

from __future__ import annotations

import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text

from app import __version__
from app.api.v1.router import api_router, ws_router
from app.core.config import settings
from app.core.database import SessionLocal, create_tables, engine
from app.core.exceptions import setup_exception_handlers
from app.core.logging_config import configure_logging
from app.core.ratelimit import limiter
from app.core.storage import get_storage

configure_logging()


def _check_database() -> str:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return "ok"
    except Exception:
        return "unavailable"


def _check_storage() -> str:
    try:
        get_storage()
        return "ok"
    except Exception:
        return "unavailable"


def _check_ml() -> str:
    if not settings.ML_ENABLED:
        return "disabled"
    from app.services.ml_client import MlClient

    return "ok" if MlClient().available() else "unavailable"


@asynccontextmanager
async def lifespan(app: FastAPI):
    if settings.is_sqlite:
        Path("data").mkdir(parents=True, exist_ok=True)
    if settings.DEBUG or settings.is_sqlite:
        create_tables()
    yield


app = FastAPI(
    title=settings.APP_NAME,
    description=(
        "Static Application Security Testing (SAST) platform: hybrid rule + ML "
        "vulnerability detection across 14 languages, async scanning, JWT auth."
    ),
    version=__version__,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    openapi_url="/api/openapi.json",
    lifespan=lifespan,
)

setup_exception_handlers(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Process-Time", "X-RateLimit-Remaining"],
)
app.add_middleware(GZipMiddleware, minimum_size=1024)


@app.middleware("http")
async def observability_middleware(request: Request, call_next):
    started = time.perf_counter()

    if settings.RATE_LIMIT_ENABLED and request.url.path.startswith("/api/"):
        client = request.client.host if request.client else "unknown"
        allowed, remaining = limiter.check(client)
        if not allowed:
            return JSONResponse(
                status_code=429,
                content={
                    "error": "RATE_LIMITED",
                    "message": "Too many requests - slow down and retry shortly",
                    "type": "rate_limit_error",
                },
                headers={"Retry-After": str(settings.RATE_LIMIT_PERIOD)},
            )
    else:
        remaining = -1

    response = await call_next(request)
    response.headers["X-Process-Time"] = f"{(time.perf_counter() - started) * 1000:.1f}ms"
    if remaining >= 0:
        response.headers["X-RateLimit-Remaining"] = str(remaining)
    return response


app.include_router(api_router, prefix=settings.API_V1_PREFIX)
app.include_router(ws_router)


@app.get("/health", tags=["Meta"])
async def health() -> dict:
    database = _check_database()
    payload = {
        "status": "healthy" if database == "ok" else "degraded",
        "service": "securecode-sast",
        "version": __version__,
        "environment": settings.ENVIRONMENT,
        "database": database,
        "storage": _check_storage(),
        "ml_service": _check_ml(),
    }
    return payload


@app.get("/", tags=["Meta"])
async def root() -> dict:
    return {
        "message": f"{settings.APP_NAME} API",
        "version": __version__,
        "docs": "/api/docs",
        "health": "/health",
        "openapi": "/api/openapi.json",
    }


# --------------------------------------------------------------------------- static frontend
# When `make build` produced frontend/dist the API serves the SPA from the same
# origin (single-container deployment). During development Vite runs separately.
_FRONTEND_DIST = Path(os.getenv("FRONTEND_DIST", Path(__file__).resolve().parents[2] / "frontend" / "dist"))

if _FRONTEND_DIST.is_dir():
    assets = _FRONTEND_DIST / "assets"
    if assets.is_dir():
        app.mount("/assets", StaticFiles(directory=assets), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    async def spa(full_path: str):
        candidate = _FRONTEND_DIST / full_path
        if full_path and candidate.is_file():
            return FileResponse(candidate)
        return FileResponse(_FRONTEND_DIST / "index.html")


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=int(os.getenv("PORT", "8000")),
        reload=settings.DEBUG,
        log_level="debug" if settings.DEBUG else "info",
    )
