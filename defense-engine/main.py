"""Management API and application lifespan for the defense engine."""

from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from anomaly_ai import AnomalyDetector
from proxy import DefenseProxy
from virtual_patcher import VirtualPatcher

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
state: dict[str, Any] = {
    "tls_upgrade": True, "virtual_patch": True, "ai_anomaly": True,
    "blocked_count": 0, "allowed_count": 0, "ai_flagged_count": 0,
}
started_at = time.monotonic()
patcher = VirtualPatcher(os.getenv("VIRTUAL_PATCH_RULES") or None)
detector = AnomalyDetector(profile_path=os.getenv("ANOMALY_PROFILE") or None)
subscribers: set[asyncio.Queue[dict]] = set()


async def broadcast(event: dict) -> None:
    for queue in tuple(subscribers):
        try:
            queue.put_nowait(event)
        except asyncio.QueueFull:
            try:
                queue.get_nowait()
                queue.put_nowait(event)
            except (asyncio.QueueEmpty, asyncio.QueueFull):
                pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    proxy = DefenseProxy(patcher, detector, broadcast, state)
    # start() binds the TLS server and returns; asyncio then serves it alongside
    # FastAPI on the same event loop.
    await proxy.start()
    app.state.proxy = proxy
    try:
        yield
    finally:
        await proxy.close()


app = FastAPI(title="Defense Engine", version="1.0.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://localhost:3000"],
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])


class ToggleRequest(BaseModel):
    layer: str
    enabled: bool


class PatchRequest(BaseModel):
    cve_id: str = Field(min_length=1, max_length=100)
    description: str = Field(min_length=1, max_length=500)
    max_length: int | None = Field(default=None, ge=1)
    blocked_regex: str | None = Field(default=None, max_length=500)
    allowed_prefixes: list[str] = Field(default_factory=list)


@app.get("/api/status")
async def status() -> dict:
    return {
        "tls_upgrade": state["tls_upgrade"], "virtual_patch": state["virtual_patch"],
        "ai_anomaly": state["ai_anomaly"], "sandbox": True,
        "anomaly_profile": detector.profile_id,
        "active_rules": len(patcher.rules), "allowed_count": state["allowed_count"],
        "blocked_count": state["blocked_count"], "ai_flagged_count": state["ai_flagged_count"],
        "uptime_sec": int(time.monotonic() - started_at),
    }


@app.post("/api/shield/toggle")
async def toggle_shield(request: ToggleRequest) -> dict:
    if request.layer not in {"virtual_patch", "ai_anomaly", "all"}:
        raise HTTPException(status_code=400, detail="layer must be virtual_patch, ai_anomaly, or all")
    layers = ("virtual_patch", "ai_anomaly") if request.layer == "all" else (request.layer,)
    for layer in layers:
        state[layer] = request.enabled
    await broadcast({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "layer": "control", "severity": "info", "cve_id": None,
                     "ai_score": 0.0, "action": "ALLOWED", "payload_preview": "",
                     "details": f"Shield {'enabled' if request.enabled else 'disabled'}"})
    return {"ok": True, "layer": request.layer, "enabled": request.enabled}


@app.post("/api/patches/push")
async def push_patch(request: PatchRequest) -> dict:
    rule = request.dict()
    try:
        patcher.add_rule(rule)
    except (ValueError, OSError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    await broadcast({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                     "layer": "virtual_patch", "severity": "info", "cve_id": request.cve_id,
                     "ai_score": 0.0, "action": "ALLOWED", "payload_preview": "",
                     "details": f"Patch added: {request.description}"})
    return {"ok": True, "active_rules": len(patcher.rules), "cve_id": request.cve_id}


@app.websocket("/ws/events")
async def websocket_events(websocket: WebSocket) -> None:
    await websocket.accept()
    queue: asyncio.Queue[dict] = asyncio.Queue(maxsize=256)
    subscribers.add(queue)
    try:
        while True:
            event = await queue.get()
            await websocket.send_json(event)
    except WebSocketDisconnect:
        pass
    finally:
        subscribers.discard(queue)
