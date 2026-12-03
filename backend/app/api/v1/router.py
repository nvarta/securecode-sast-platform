"""Aggregate API v1 router."""

from fastapi import APIRouter

from app.api.v1 import auth, projects, scan, users, websocket

api_router = APIRouter()
api_router.include_router(auth.router, prefix="/auth", tags=["Authentication"])
api_router.include_router(scan.router, prefix="/scans", tags=["Scans"])
api_router.include_router(projects.router, prefix="/projects", tags=["Projects"])
api_router.include_router(users.router, prefix="/users", tags=["Users"])

ws_router = APIRouter()
ws_router.include_router(websocket.router, tags=["Realtime"])
