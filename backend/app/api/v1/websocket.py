"""WebSocket endpoint for real-time scan progress events."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

from app.core import database as db_module
from app.core.security import decode_token
from app.models.user import User

logger = logging.getLogger(__name__)
router = APIRouter()


class ConnectionManager:
    """Tracks websocket clients and fans out scan events."""

    def __init__(self) -> None:
        self._connections: List[WebSocket] = []
        self._lock = asyncio.Lock()

    @property
    def count(self) -> int:
        return len(self._connections)

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.append(websocket)
        logger.debug("Websocket connected (total=%s)", len(self._connections))

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            if websocket in self._connections:
                self._connections.remove(websocket)
        logger.debug("Websocket disconnected (total=%s)", len(self._connections))

    async def broadcast(self, message: Dict[str, Any]) -> None:
        if not self._connections:
            return
        payload = json.dumps(message, default=str)
        stale: List[WebSocket] = []
        async with self._lock:
            targets = list(self._connections)
        for connection in targets:
            try:
                await connection.send_text(payload)
            except Exception:
                stale.append(connection)
        for connection in stale:
            await self.disconnect(connection)


manager = ConnectionManager()


def _authenticate(token: Optional[str]) -> Optional[User]:
    if not token:
        return None
    try:
        payload = decode_token(token)
    except ValueError:
        return None
    if payload.get("type") != "access":
        return None
    db = db_module.SessionLocal()
    try:
        return db.get(User, int(payload.get("user_id") or payload.get("sub") or 0))
    except (TypeError, ValueError):
        return None
    finally:
        db.close()


@router.websocket("/ws/scans")
async def scan_events(websocket: WebSocket, token: Optional[str] = Query(default=None)) -> None:
    user = _authenticate(token)
    if user is None:
        await websocket.close(code=4401)
        return

    await manager.connect(websocket)
    try:
        await websocket.send_json({"type": "connected", "data": {"user": user.username, "connection": manager.count}})
        while True:
            # Keep the socket open; clients may send {"type":"ping"}.
            raw = await websocket.receive_text()
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                message = {"type": raw}
            if message.get("type") == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    except Exception as exc:  # pragma: no cover - transport fault
        logger.debug("Websocket error: %s", exc)
    finally:
        await manager.disconnect(websocket)
