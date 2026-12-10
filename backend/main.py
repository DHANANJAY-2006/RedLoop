from __future__ import annotations

import json
import os
from pathlib import Path
from typing import AsyncIterator

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

load_dotenv(Path(__file__).resolve().parent.parent / ".env")
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sse_starlette.sse import EventSourceResponse
from starlette.middleware.wsgi import WSGIMiddleware

from forensics import (
    analyze_evidence,
    answer_forensic_question,
    generate_forensic_report,
)
from gold import analyze_gold_session
from logs import log_buffer
from orchestrator import run_campaign
from shield import (
    build_cyclonedx,
    build_fix_brief,
    build_openvex,
    build_sarif,
    evaluate_policy,
    scan_code,
    scan_dependencies,
    scan_github,
    scan_url,
)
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


class ShieldScanRequest(BaseModel):
    mode: str = Field(..., pattern="^(code|dependencies|url|github)$")
    input: str = Field(..., min_length=1, max_length=100_000)
    filename: str = "snippet.py"
    depth: str = Field("deep", pattern="^(basic|major|deep)$")
    focus: str = Field("all", pattern="^(all|breach|bug)$")
    fail_on: str = Field("high", pattern="^(critical|high|medium|low|none)$")
    baseline_fingerprints: list[str] = Field(default_factory=list)
    new_findings_only: bool = False


@app.post("/api/shield/scan")
async def shield_scan(payload: ShieldScanRequest) -> JSONResponse:
    try:
        if payload.mode == "code":
            raw = scan_code(
                payload.input,
                filename=payload.filename or "snippet.py",
                depth=payload.depth,
                focus=payload.focus,
            )
        elif payload.mode == "dependencies":
            raw = await scan_dependencies(
                payload.input,
                manifest_name=payload.filename or "package.json",
            )
        elif payload.mode == "url":
            raw = await scan_url(payload.input, asgi_app=app)
        else:
            raw = await scan_github(payload.input)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    all_findings = raw["findings"]
    baseline_set = set(payload.baseline_fingerprints)
    for f in all_findings:
        f["baselined"] = f["fingerprint"] in baseline_set

    findings = (
        [f for f in all_findings if not f["baselined"]]
        if payload.new_findings_only
        else all_findings
    )

    triage_summary = {
        "show": sum(1 for f in findings if f.get("triage") == "show"),
        "review": sum(1 for f in findings if f.get("triage") == "review"),
        "hide": sum(1 for f in findings if f.get("triage") == "hide"),
    }

    policy = evaluate_policy(findings, fail_on=payload.fail_on)
    target = raw["target"]
    components = raw.get("components") or []

    evidence = {
        "sarif": build_sarif(target, findings),
        "cyclonedx": build_cyclonedx(target, components, findings),
        "openvex": build_openvex(target, findings),
        "fix_brief": build_fix_brief(target, policy, findings),
    }

    return JSONResponse(
        {
            "mode": payload.mode,
            "target": target,
            "steps": raw.get("steps") or [],
            "findings": findings,
            "all_findings_count": len(all_findings),
            "triage_summary": triage_summary,
            "policy": policy,
            "evidence": evidence,
        }
    )


class EyeAnalyzeRequest(BaseModel):
    filename: str = "evidence.log"
    content: str | None = None
    content_base64: str | None = None


class EyeReportRequest(BaseModel):
    analysis: dict


class EyeChatRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    analysis: dict


@app.post("/api/eye/analyze")
def eye_analyze(payload: EyeAnalyzeRequest) -> JSONResponse:
    try:
        result = analyze_evidence(
            filename=payload.filename or "evidence.log",
            content=payload.content,
            content_base64=payload.content_base64,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


@app.post("/api/eye/report")
async def eye_report(payload: EyeReportRequest) -> JSONResponse:
    result = await generate_forensic_report(payload.analysis)
    return JSONResponse(result)


@app.post("/api/eye/chat")
async def eye_chat(payload: EyeChatRequest) -> JSONResponse:
    result = await answer_forensic_question(payload.question, payload.analysis)
    return JSONResponse(result)


class GoldAnalyzeRequest(BaseModel):
    target_name: str = "Northstar Market (http://127.0.0.1:4173)"
    raw_trace: str = Field(..., min_length=1, max_length=200_000)
    external_findings_raw: str | None = None


@app.post("/api/gold/analyze")
def gold_analyze(payload: GoldAnalyzeRequest) -> JSONResponse:
    try:
        result = analyze_gold_session(
            target_name=payload.target_name or "Northstar Market",
            raw_trace=payload.raw_trace,
            external_findings_raw=payload.external_findings_raw,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)
