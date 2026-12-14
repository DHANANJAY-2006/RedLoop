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

from browser_search import run_browser_search
from copilot import ask_security_copilot
from forensics import (
    analyze_evidence,
    answer_forensic_question,
    generate_forensic_report,
)
from gold import analyze_gold_session
from inspector import (
    analyze_token_entropy,
    audit_passive_response,
    parse_curl_command,
    repeat_http_request,
)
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
    input: str = Field("", max_length=200_000)
    filename: str = "snippet.py"
    files: list[dict[str, str]] | None = None
    github_token: str | None = None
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
                files=payload.files,
            )
        elif payload.mode == "dependencies":
            if not payload.input.strip():
                raise ValueError("Paste or upload a package.json, package-lock.json, requirements.txt, go.mod, or Cargo.toml manifest.")
            raw = await scan_dependencies(
                payload.input,
                manifest_name=payload.filename or "package.json",
            )
        elif payload.mode == "url":
            if not payload.input.strip():
                raise ValueError("Enter a public https:// target URL to probe.")
            raw = await scan_url(payload.input)
        else:
            if not payload.input.strip():
                raise ValueError("Enter a GitHub repository (owner/repo or https://github.com/owner/repo).")
            raw = await scan_github(payload.input, github_token=payload.github_token)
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
    files: list[dict[str, str]] | None = None
    abuseipdb_key: str | None = None


class EyeReportRequest(BaseModel):
    analysis: dict


class EyeChatRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=2000)
    analysis: dict


@app.post("/api/eye/analyze")
async def eye_analyze(payload: EyeAnalyzeRequest) -> JSONResponse:
    try:
        result = await analyze_evidence(
            filename=payload.filename or "evidence.log",
            content=payload.content,
            content_base64=payload.content_base64,
            files=payload.files,
            abuseipdb_key=payload.abuseipdb_key,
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
    target_name: str = ""
    input_mode: str = Field("trace", pattern="^(trace|url)$")
    raw_trace: str = Field("", max_length=400_000)
    target_url: str = ""
    external_findings_raw: str | None = None


@app.post("/api/gold/analyze")
async def gold_analyze(payload: GoldAnalyzeRequest) -> JSONResponse:
    try:
        result = await analyze_gold_session(
            target_name=payload.target_name,
            input_mode=payload.input_mode,
            raw_trace=payload.raw_trace,
            target_url=payload.target_url,
            external_findings_raw=payload.external_findings_raw,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


class SearchRequest(BaseModel):
    query: str = Field(..., min_length=1, max_length=500)


@app.get("/api/search")
async def search_get(q: str = "") -> JSONResponse:
    try:
        result = await run_browser_search(q)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


@app.post("/api/search")
async def search_post(payload: SearchRequest) -> JSONResponse:
    try:
        result = await run_browser_search(payload.query)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


class CopilotAskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=3000)
    context: dict = Field(default_factory=dict)


@app.post("/api/copilot/ask")
async def copilot_ask(payload: CopilotAskRequest) -> JSONResponse:
    try:
        result = await ask_security_copilot(payload.question, payload.context)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


class InspectorRepeatRequest(BaseModel):
    method: str = Field("GET", min_length=1, max_length=16)
    url: str = Field(..., min_length=1, max_length=4000)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str | None = Field(None, max_length=200_000)
    follow_redirects: bool = False
    custom_rules: list[dict[str, str]] = Field(default_factory=list, max_length=50)


@app.post("/api/inspector/repeat")
async def inspector_repeat(payload: InspectorRepeatRequest) -> JSONResponse:
    try:
        result = await repeat_http_request(
            method=payload.method,
            url=payload.url,
            headers=payload.headers,
            body=payload.body,
            follow_redirects=payload.follow_redirects,
            custom_rules=payload.custom_rules,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)


class InspectorAuditRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=4000)
    headers: dict[str, str] = Field(default_factory=dict)
    body: str = Field("", max_length=200_000)
    custom_rules: list[dict[str, str]] = Field(default_factory=list, max_length=50)


@app.post("/api/inspector/audit")
async def inspector_audit(payload: InspectorAuditRequest) -> JSONResponse:
    notes = audit_passive_response(
        url=payload.url,
        headers=payload.headers,
        body=payload.body,
        custom_rules=payload.custom_rules,
    )
    return JSONResponse({"notes": notes})


class InspectorCurlRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=40_000)


@app.post("/api/inspector/parse-curl")
async def inspector_parse_curl(payload: InspectorCurlRequest) -> JSONResponse:
    try:
        parsed = parse_curl_command(payload.command)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(parsed)


class InspectorEntropyRequest(BaseModel):
    tokens: list[str] = Field(..., min_length=1, max_length=5000)


@app.post("/api/inspector/entropy")
async def inspector_entropy(payload: InspectorEntropyRequest) -> JSONResponse:
    try:
        result = analyze_token_entropy(payload.tokens)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(result)
