from __future__ import annotations

import json
import os
from pathlib import Path
from typing import AsyncIterator

from dotenv import load_dotenv
from fastapi import FastAPI, Request

load_dotenv(Path(__file__).resolve().parent.parent / ".env")
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sse_starlette.sse import EventSourceResponse
from starlette.middleware.wsgi import WSGIMiddleware

from logs import log_buffer
from orchestrator import run_campaign
from target import target_app
from techniques import TECHNIQUES

app = FastAPI(title="RedLoop", version="0.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

app.mount("/t", WSGIMiddleware(target_app))


@app.get("/api/health")
def health() -> JSONResponse:
    return JSONResponse({"ok": True})


@app.get("/api/techniques")
def list_techniques() -> JSONResponse:
    return JSONResponse(
        [
            {"short": t.SHORT, "name": t.NAME}
            for t in TECHNIQUES.values()
        ]
    )


@app.get("/api/logs")
def read_logs(run_id: str | None = None, after: str | None = None) -> JSONResponse:
    if run_id:
        records = log_buffer.by_run(run_id)
    else:
        records = log_buffer.since(after)
    return JSONResponse([r.to_dict() for r in records])


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@app.get("/api/run")
async def run_sse(technique: str, request: Request) -> EventSourceResponse:
    host = os.environ.get("INTERNAL_TARGET_URL", "")
    client_ip = _client_ip(request)

    async def event_gen() -> AsyncIterator[dict]:
        async for event in run_campaign(
            technique,
            host,
            client_ip,
            asgi_app=None if host else app,
        ):
            if await request.is_disconnected():
                return
            yield {"event": event["type"], "data": json.dumps(event)}

    return EventSourceResponse(event_gen())
