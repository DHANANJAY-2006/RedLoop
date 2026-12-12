"""Red-Gold behavioral modeling, access-boundary, and passive verification engine.

Implements:
- Live Public URL Crawler (SSRF-guarded): discovers same-origin routes, forms,
  robots/sitemap entries, and OpenAPI/Swagger endpoints on a real public URL and
  records anonymous HTTP boundary responses.
- Multi-Format Log & Trace Observer + Sanitizer: ingests real HAR 1.2 exports,
  Nginx/Apache combined access logs, JSON/NDJSON HTTP event logs, or structured
  request traces, stripping passwords, cookies, Bearer tokens, JWTs, API keys,
  and emails prior to modeling.
- SYNTRIX: reconstructs per-actor multi-step stateful workflows and infers
  evidence-backed business/security rules.
- GHOSTTRACE: builds a Role × Normalized-Resource matrix (ALLOWED / DENIED /
  MIXED / UNOBSERVED).
- Unified Intelligence Graph: merges roles, workflows, resources, and findings
  into nodes + edges.
- Reasoning & Trust-Boundary Scorecard: flags real privilege leaks, missing auth
  boundaries, workflow state skips, and trace credential exposure, imports real
  SARIF/Trivy/ZAP/Burp findings, scores 5 trust-boundary hygiene dimensions, and
  exports Markdown, HTML, CSV, and JSON.
"""

from __future__ import annotations

import asyncio
import csv
import hashlib
import html
import io
import json
import os
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from shield import validate_public_url

SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|cookie|set-cookie|authorization|token|secret|api[_-]?key|session|csrf)",
    re.I,
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.I)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")

ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)

TRUST_BOUNDARY_CHECKS: tuple[dict[str, str], ...] = (
    {
        "id": "TB-01",
        "category": "Privilege Isolation",
        "label": "Admin & privileged routes enforce 401/403 against lower roles",
    },
    {
        "id": "TB-02",
        "category": "Access Control",
        "label": "Parameterized object routes ({id}) enforce ownership checks",
    },
    {
        "id": "TB-03",
        "category": "Workflow Integrity",
        "label": "Multi-step state flows preserve prerequisite transitions",
    },
    {
        "id": "TB-04",
        "category": "Business Logic",
        "label": "Sensitive redemption & mutation actions enforce idempotency",
    },
    {
        "id": "TB-05",
        "category": "Trace & Header Hygiene",
        "label": "No raw tokens, cookies, credentials, or exposed specs in traffic",
    },
)


def _sanitize_text(text: str, stats: dict[str, int]) -> str:
    if not text:
        return ""
    out = text
    out, n_bearer = BEARER_RE.subn(r"\1[REDACTED_TOKEN]", out)
    out, n_jwt = JWT_RE.subn("[REDACTED_JWT]", out)
    out, n_email = EMAIL_RE.subn("[REDACTED_EMAIL]", out)
    out, n_kv = re.subn(
        r"((?:password|passwd|token|secret|cookie|api_key|session)=)([^&\s;]+)",
        r"\1[REDACTED]",
        out,
        flags=re.I,
    )
    stats["tokens"] += n_bearer + n_jwt
    stats["emails"] += n_email
    stats["secrets"] += n_kv
    return out


def _sanitize_obj(obj: Any, stats: dict[str, int]) -> Any:
    if isinstance(obj, dict):
        clean: dict[str, Any] = {}
        for k, v in obj.items():
            if SENSITIVE_KEY_RE.search(str(k)):
                stats["secrets"] += 1
                clean[k] = "[REDACTED]"
            else:
                clean[k] = _sanitize_obj(v, stats)
        return clean
    if isinstance(obj, list):
        return [_sanitize_obj(x, stats) for x in obj]
    if isinstance(obj, str):
        return _sanitize_text(obj, stats)
    return obj


def _normalize_resource(path: str) -> str:
    clean = path.split("?", 1)[0].strip() or "/"
    segments = []
    for seg in clean.split("/"):
        if not seg:
            continue
        if re.fullmatch(r"\d+|[0-9a-fA-F\-]{8,}|(?:ord|usr|user|item|gc|inv)-\w+", seg, re.I):
            segments.append("{id}")
        else:
            segments.append(seg)
    return "/" + "/".join(segments)


def _infer_role_from_signals(
    *,
    explicit_role: str = "",
    headers: list[dict[str, Any]] | dict[str, Any] | None = None,
    user: str = "",
    path: str = "",
) -> str:
    if explicit_role.strip():
        return explicit_role.strip().lower()

    header_blob = ""
    if isinstance(headers, dict):
        header_blob = " ".join(f"{k}:{v}" for k, v in headers.items())
    elif isinstance(headers, list):
        header_blob = " ".join(f"{h.get('name', '')}:{h.get('value', '')}" for h in headers if isinstance(h, dict))

    combined = f"{user} {header_blob} {path}".lower()
    if user and user not in {"-", "anonymous", "guest"}:
        if "admin" in user.lower():
            return "admin"
        if any(k in user.lower() for k in ("seller", "vendor", "staff", "mod")):
            return "seller"
        return "authenticated"

    if any(k in header_blob.lower() for k in ("authorization", "bearer ", "cookie", "x-api-key", "x-auth")):
        if "admin" in combined:
            return "admin"
        if any(k in combined for k in ("seller", "vendor", "merchant")):
            return "seller"
        return "authenticated"

    return "anonymous"


def _parse_trace_events(raw_trace: str) -> list[dict[str, Any]]:
    stripped = raw_trace.strip()
    if not stripped:
        return []

    items: list[dict[str, Any]] = []
    if stripped.startswith("["):
        data = json.loads(stripped)
        if isinstance(data, list):
            items = [x for x in data if isinstance(x, dict)]
        return items

    if stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                if isinstance(obj.get("log"), dict) and isinstance(obj["log"].get("entries"), list):
                    for idx, entry in enumerate(obj["log"]["entries"], start=1):
                        req = entry.get("request") or {}
                        resp = entry.get("response") or {}
                        url_str = str(req.get("url") or "/")
                        parsed_url = urlparse(url_str)
                        path = parsed_url.path or "/"
                        if parsed_url.query:
                            path = f"{path}?{parsed_url.query}"
                        req_headers = req.get("headers") or []
                        inferred_role = _infer_role_from_signals(headers=req_headers, path=path)
                        items.append(
                            {
                                "id": f"har-{idx}",
                                "ts": entry.get("startedDateTime", ""),
                                "role": inferred_role,
                                "actor": f"{inferred_role}:{parsed_url.netloc or 'session'}",
                                "method": req.get("method", "GET"),
                                "path": path,
                                "status": resp.get("status", 200),
                                "headers": req_headers,
                                "body": (req.get("postData") or {}).get("text", ""),
                            }
                        )
                    return items
                if isinstance(obj.get("events"), list):
                    return [x for x in obj["events"] if isinstance(x, dict)]
                return [obj]
        except json.JSONDecodeError:
            pass  # Fall through to NDJSON / line-by-line parsing

    for idx, ln in enumerate(stripped.splitlines(), start=1):
        s = ln.strip()
        if not s:
            continue
        if s.startswith("{"):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    items.append(parsed)
                continue
            except json.JSONDecodeError:
                pass

        m_acc = ACCESS_LOG_RE.match(s)
        if m_acc:
            gd = m_acc.groupdict()
            role = _infer_role_from_signals(user=gd["user"], path=gd["path"])
            actor = gd["user"] if gd["user"] != "-" else gd["ip"]
            items.append(
                {
                    "id": f"log-{idx}",
                    "ts": gd["ts"],
                    "role": role,
                    "actor": actor,
                    "method": gd["method"],
                    "path": gd["path"],
                    "status": int(gd["status"]),
                    "note": gd.get("ua") or "",
                }
            )
            continue

        parts = s.split()
        if len(parts) >= 4 and parts[3].isdigit():
            items.append(
                {
                    "id": f"line-{idx}",
                    "role": parts[0],
                    "method": parts[1].upper(),
                    "path": parts[2],
                    "status": int(parts[3]),
                    "step": parts[4] if len(parts) > 4 else "",
                }
            )
        elif len(parts) >= 2 and parts[0].upper() in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
            items.append(
                {
                    "id": f"line-{idx}",
                    "role": "anonymous",
                    "method": parts[0].upper(),
                    "path": parts[1],
                    "status": int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else 200,
                }
            )
    return items


def _parse_external_findings(raw_import: str | None, stats: dict[str, int]) -> list[dict[str, Any]]:
    if not raw_import or not raw_import.strip():
        return []

    stripped = raw_import.strip()
    imported: list[dict[str, Any]] = []

    # Support Burp XML exports safely without XML parser entity expansion
    if stripped.startswith("<"):
        for idx, block in enumerate(re.findall(r"<issue>(.*?)</issue>", stripped, re.S), start=1):
            name_m = re.search(r"<name>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</name>", block, re.S)
            sev_m = re.search(r"<severity>(.*?)</severity>", block, re.S)
            path_m = re.search(r"<path>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</path>", block, re.S)
            detail_m = re.search(r"<issueDetail>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</issueDetail>", block, re.S)
            imported.append(
                {
                    "id": f"imp-burp-{idx}",
                    "source": "Burp Suite",
                    "title": _sanitize_text((name_m.group(1) if name_m else "Burp Finding").strip(), stats),
                    "severity": (sev_m.group(1).strip().lower() if sev_m else "medium"),
                    "status": "Observed",
                    "category": "Imported Tool",
                    "resource": _sanitize_text((path_m.group(1) if path_m else "/").strip(), stats),
                    "description": _sanitize_text(re.sub(r"<[^>]+>", "", detail_m.group(1) if detail_m else ""), stats)[:240],
                    "evidenceIds": [],
                }
            )
        return imported

    try:
        data = json.loads(stripped)
    except json.JSONDecodeError:
        return []

    # SARIF 2.1.0 (Semgrep / Red-Shield / CodeQL)
    if isinstance(data, dict) and isinstance(data.get("runs"), list):
        for run in data["runs"]:
            tool_name = str(((run.get("tool") or {}).get("driver") or {}).get("name") or "SARIF")
            for idx, res in enumerate(run.get("results") or [], start=1):
                msg = _sanitize_text(str((res.get("message") or {}).get("text") or ""), stats)
                lvl = str(res.get("level") or "warning").lower()
                sev = "high" if lvl == "error" else "medium" if lvl == "warning" else "low"
                loc = (((res.get("locations") or [{}])[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri") or "imported"
                imported.append(
                    {
                        "id": f"imp-sarif-{idx}",
                        "source": tool_name,
                        "title": str(res.get("ruleId") or f"{tool_name} Finding"),
                        "severity": sev,
                        "status": "Observed",
                        "category": "Imported Tool",
                        "resource": loc,
                        "description": msg,
                        "evidenceIds": [],
                    }
                )
        return imported

    # Trivy JSON
    if isinstance(data, dict) and isinstance(data.get("Results"), list):
        for r in data["Results"]:
            target = str(r.get("Target") or "trivy")
            for idx, v in enumerate(r.get("Vulnerabilities") or [], start=1):
                imported.append(
                    {
                        "id": f"imp-trivy-{idx}",
                        "source": "Trivy",
                        "title": f"{v.get('PkgName', 'pkg')}: {v.get('VulnerabilityID', 'CVE')}",
                        "severity": str(v.get("Severity") or "medium").lower(),
                        "status": "Observed",
                        "category": "Imported Tool",
                        "resource": target,
                        "description": _sanitize_text(str(v.get("Title") or v.get("Description") or ""), stats)[:220],
                        "evidenceIds": [],
                    }
                )
        return imported

    # OWASP ZAP / generic JSON list
    alerts: list[Any] = []
    if isinstance(data, dict):
        alerts = data.get("alerts") or data.get("issues") or data.get("findings") or []
    elif isinstance(data, list):
        alerts = data

    for idx, a in enumerate(alerts, start=1):
        if not isinstance(a, dict):
            continue
        imported.append(
            {
                "id": f"imp-ext-{idx}",
                "source": str(a.get("source") or "External Scanner"),
                "title": _sanitize_text(str(a.get("name") or a.get("alert") or a.get("title") or "Imported Alert"), stats),
                "severity": str(a.get("risk") or a.get("severity") or "medium").lower(),
                "status": "Observed",
                "category": "Imported Tool",
                "resource": _sanitize_text(str(a.get("url") or a.get("resource") or a.get("path") or "/"), stats),
                "description": _sanitize_text(str(a.get("description") or a.get("desc") or ""), stats)[:240],
                "evidenceIds": [],
            }
        )
    return imported


def _infer_step_name(path: str, explicit: str = "") -> str:
    if explicit:
        return explicit
    norm = _normalize_resource(path).lower()
    if "cart" in norm or "bag" in norm:
        return "cart"
    if "checkout" in norm or "payment" in norm or "pay" in norm:
        return "checkout"
    if "gift" in norm or "redeem" in norm or "coupon" in norm or "promo" in norm:
        return "gift_card_redeem"
    if "return" in norm or "cancel" in norm or "refund" in norm:
        return "return_cancel"
    if any(k in norm for k in ("login", "auth", "signin", "token", "oauth")):
        return "authenticate"
    if "admin" in norm:
        return "admin_action"
    if any(k in norm for k in ("seller", "vendor", "dashboard")):
        return "seller_action"
    if "order" in norm or "invoice" in norm or "account" in norm:
        return "order_view"
    if any(k in norm for k in ("openapi", "swagger", "graphql", "api")):
        return "api_endpoint"
    return "browse"


async def crawl_public_url(target_url: str) -> tuple[str, list[dict[str, Any]]]:
    """Passively observe a real public URL's links, forms, robots/sitemap, and boundary status codes."""
    validated = validate_public_url(target_url)
    parsed_root = urlparse(validated)
    origin = f"{parsed_root.scheme}://{parsed_root.netloc}"

    observed: list[dict[str, Any]] = []
    discovered_paths: list[tuple[str, str, str]] = []  # (method, path, note)
    seen_targets: set[tuple[str, str]] = set()

    def _queue_path(method: str, candidate: str, note: str) -> None:
        joined = urljoin(origin + "/", candidate.strip())
        pu = urlparse(joined)
        if pu.scheme in {"http", "https"} and pu.netloc == parsed_root.netloc:
            path = pu.path or "/"
            if pu.query:
                path = f"{path}?{pu.query}"
            key = (method.upper(), path)
            if key not in seen_targets and len(discovered_paths) < 16:
                seen_targets.add(key)
                discovered_paths.append((method.upper(), path, note))

    async with httpx.AsyncClient(
        timeout=7.0,
        follow_redirects=False,
        headers={"User-Agent": "RedLoop-RedGold-Observer/2.0"},
    ) as client:
        try:
            root_resp = await client.get(validated)
        except Exception as exc:
            raise ValueError(f"Unable to connect to {validated}: {exc}") from exc

        root_path = parsed_root.path or "/"
        observed.append(
            {
                "id": "live-1",
                "ts": "live-crawl",
                "role": "anonymous",
                "actor": f"anonymous@{parsed_root.netloc}",
                "method": "GET",
                "path": root_path,
                "status": root_resp.status_code,
                "note": f"Root document ({root_resp.headers.get('content-type', 'unknown').split(';')[0]})",
                "body": root_resp.text[:300] if root_resp.headers.get("content-type", "").startswith("text") else "",
            }
        )
        seen_targets.add(("GET", root_path))

        html_body = root_resp.text[:120_000] if "html" in root_resp.headers.get("content-type", "").lower() else ""

        # Extract same-origin <a href>, <form action>, and JS /api/... references
        for href in re.findall(r'<a[^>]+href=["\']([^"\'#]+)["\']', html_body, re.I):
            _queue_path("GET", href, "Discovered <a href> navigation link")
        for form_tag in re.findall(r"<form([^>]*)>", html_body, re.I):
            act_m = re.search(r'action=["\']([^"\']+)["\']', form_tag, re.I)
            met_m = re.search(r'method=["\']([^"\']+)["\']', form_tag, re.I)
            if act_m:
                _queue_path((met_m.group(1) if met_m else "GET"), act_m.group(1), "Discovered HTML <form> target")
        for api_ref in re.findall(r'["\'](/(?:api|v\d+|graphql|auth|admin)/[A-Za-z0-9_./\-]+)["\']', html_body):
            _queue_path("GET", api_ref, "Referenced script API route")

        # Always passively inspect common discovery / trust-boundary metadata routes
        for probe_path, probe_note in (
            ("/robots.txt", "Crawler policy check"),
            ("/sitemap.xml", "Sitemap discovery"),
            ("/openapi.json", "Exposed OpenAPI specification check"),
            ("/swagger.json", "Exposed Swagger specification check"),
            ("/.well-known/security.txt", "Security contact policy"),
        ):
            _queue_path("GET", probe_path, probe_note)

        # Fetch robots.txt synchronously to seed any Disallow paths into boundary checks
        try:
            rob = await client.get(f"{origin}/robots.txt")
            if rob.status_code == 200 and len(rob.text) < 20_000:
                for dis in re.findall(r"(?i)^Disallow:\s*(\S+)", rob.text, re.M):
                    if dis.startswith("/") and len(dis) > 1:
                        _queue_path("GET", dis.rstrip("*"), "Listed in robots.txt Disallow")
        except Exception:
            pass

        async def _probe_one(idx_num: int, method: str, path: str, note: str) -> dict[str, Any]:
            # Never submit unprompted mutating requests on live third-party targets — observe safely with GET/HEAD
            safe_method = "GET" if method in {"GET", "HEAD"} else "OPTIONS"
            try:
                resp = await client.request(safe_method, urljoin(origin + "/", path.lstrip("/")))
                ct = resp.headers.get("content-type", "").split(";")[0]
                return {
                    "id": f"live-{idx_num}",
                    "ts": "live-crawl",
                    "role": "anonymous",
                    "actor": f"anonymous@{parsed_root.netloc}",
                    "method": safe_method,
                    "path": path,
                    "status": resp.status_code,
                    "note": f"{note} ({ct or 'no-ct'})",
                    "body": resp.text[:180] if "json" in ct or "text" in ct else "",
                }
            except Exception as exc:
                return {
                    "id": f"live-{idx_num}",
                    "ts": "live-crawl",
                    "role": "anonymous",
                    "actor": f"anonymous@{parsed_root.netloc}",
                    "method": safe_method,
                    "path": path,
                    "status": 0,
                    "note": f"{note} (request error: {exc})",
                    "body": "",
                }

        results = await asyncio.gather(
            *[_probe_one(idx, m, p, n) for idx, (m, p, n) in enumerate(discovered_paths, start=2)]
        )
        observed.extend([r for r in results if r["status"] > 0])

    return validated, observed


async def _synthesize_gemini_reasoning(
    target: str,
    event_count: int,
    roles: list[str],
    findings: list[dict[str, Any]],
) -> str | None:
    api_key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
    if not api_key:
        return None
    prompt = (
        f"You are RedLoop Traffic Analyzer, an application trust-boundary analyst. Target: {target}. "
        f"Events analyzed: {event_count}. Observed roles: {', '.join(roles)}. "
        f"Findings: {json.dumps(findings[:8])}. "
        "Provide a concise 3-sentence executive summary of the observed app behavior, trust boundaries, and highest-priority remediation."
    )
    try:
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.post(
                f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={api_key}",
                json={"contents": [{"parts": [{"text": prompt}]}]},
            )
            if resp.status_code == 200:
                data = resp.json()
                return (
                    data.get("candidates", [{}])[0]
                    .get("content", {})
                    .get("parts", [{}])[0]
                    .get("text", "")
                    .strip()
                    or None
                )
    except Exception:
        return None
    return None


async def analyze_gold_session(
    *,
    target_name: str = "",
    input_mode: str = "trace",
    raw_trace: str = "",
    target_url: str = "",
    external_findings_raw: str | None = None,
) -> dict[str, Any]:
    effective_target = target_name.strip()

    if input_mode == "url":
        if not target_url.strip():
            raise ValueError("Enter a public https:// URL to crawl and model.")
        validated_url, raw_items = await crawl_public_url(target_url)
        if not effective_target:
            effective_target = validated_url
    else:
        raw_items = _parse_trace_events(raw_trace)
        if not raw_items:
            raise ValueError(
                "No valid HTTP trace events found. Upload/paste a HAR 1.2 JSON file, Nginx/Apache access log, NDJSON events, or structured request lines."
            )
        if not effective_target:
            effective_target = "Uploaded HTTP Trace"

    redaction_stats = {"secrets": 0, "tokens": 0, "emails": 0}
    sanitized_events: list[dict[str, Any]] = []

    for idx, item in enumerate(raw_items, start=1):
        clean_item = _sanitize_obj(item, redaction_stats)
        raw_text_check = json.dumps(item)
        raw_had_leak = bool(
            EMAIL_RE.search(raw_text_check)
            or BEARER_RE.search(raw_text_check)
            or JWT_RE.search(raw_text_check)
            or SENSITIVE_KEY_RE.search(raw_text_check)
        )
        path = str(clean_item.get("path") or "/")
        norm_res = _normalize_resource(path)
        role = _infer_role_from_signals(
            explicit_role=str(clean_item.get("role") or ""),
            headers=item.get("headers"),
            path=path,
        )
        method = str(clean_item.get("method") or "GET").upper()
        status = int(clean_item.get("status") or 200)
        step = _infer_step_name(path, str(clean_item.get("step") or ""))
        actor = str(clean_item.get("actor") or role)
        ev_id = str(clean_item.get("id") or f"obs-{idx}")

        sanitized_events.append(
            {
                "id": ev_id,
                "ts": str(clean_item.get("ts") or f"T+{idx:02d}s"),
                "role": role,
                "actor": actor,
                "method": method,
                "path": path,
                "resource": norm_res,
                "status": status,
                "allowed": 200 <= status < 400,
                "step": step,
                "note": str(clean_item.get("note") or clean_item.get("detail") or ""),
                "bodyPreview": str(clean_item.get("body") or clean_item.get("response") or "")[:160],
                "rawHadSensitiveData": raw_had_leak,
            }
        )

    # ---------- SYNTRIX: Workflow & State-Transition Learner ----------
    workflows_by_actor: dict[str, list[dict[str, Any]]] = {}
    for ev in sanitized_events:
        workflows_by_actor.setdefault(ev["actor"], []).append(ev)

    syntrix_workflows: list[dict[str, Any]] = []
    transition_counts: dict[tuple[str, str], dict[str, Any]] = {}
    for actor, evs in workflows_by_actor.items():
        steps_seq = [e["step"] for e in evs]
        for i in range(len(evs) - 1):
            a, b = evs[i], evs[i + 1]
            key = (a["step"], b["step"])
            if key not in transition_counts:
                transition_counts[key] = {"from": a["step"], "to": b["step"], "count": 0, "evidenceIds": []}
            transition_counts[key]["count"] += 1
            transition_counts[key]["evidenceIds"].append(b["id"])
        syntrix_workflows.append(
            {
                "actor": actor,
                "role": evs[0]["role"],
                "steps": steps_seq,
                "eventIds": [e["id"] for e in evs],
            }
        )

    candidate_rules: list[dict[str, Any]] = []
    steps_seen = {e["step"] for e in sanitized_events}
    if "cart" in steps_seen and "checkout" in steps_seen:
        candidate_rules.append(
            {
                "id": "RULE-SYN-01",
                "rule": "Checkout requires an active cart session before order creation.",
                "evidenceIds": [e["id"] for e in sanitized_events if e["step"] in {"cart", "checkout"}][:4],
                "confidence": "high",
            }
        )
    if "gift_card_redeem" in steps_seen:
        candidate_rules.append(
            {
                "id": "RULE-SYN-02",
                "rule": "Gift card / coupon redemption must be idempotent (single-use per code/order).",
                "evidenceIds": [e["id"] for e in sanitized_events if e["step"] == "gift_card_redeem"][:4],
                "confidence": "high",
            }
        )
    if "return_cancel" in steps_seen:
        candidate_rules.append(
            {
                "id": "RULE-SYN-03",
                "rule": "Order return/cancel must verify resource ownership and pre-shipped state.",
                "evidenceIds": [e["id"] for e in sanitized_events if e["step"] == "return_cancel"][:4],
                "confidence": "medium",
            }
        )
    if any("/admin" in e["resource"] for e in sanitized_events):
        candidate_rules.append(
            {
                "id": "RULE-SYN-04",
                "rule": "Administrative routes (/admin*) must deny unauthenticated and lower-privilege roles.",
                "evidenceIds": [e["id"] for e in sanitized_events if "/admin" in e["resource"]][:4],
                "confidence": "high",
            }
        )
    if any("openapi" in e["resource"] or "swagger" in e["resource"] for e in sanitized_events):
        candidate_rules.append(
            {
                "id": "RULE-SYN-05",
                "rule": "API specification endpoints (/openapi.json, /swagger.json) should require auth in production.",
                "evidenceIds": [e["id"] for e in sanitized_events if "openapi" in e["resource"] or "swagger" in e["resource"]][:4],
                "confidence": "medium",
            }
        )

    # ---------- GHOSTTRACE: Role × Resource Matrix ----------
    roles_order = ["anonymous", "authenticated", "customer", "seller", "admin"]
    observed_roles = list(
        dict.fromkeys([r for r in roles_order if any(e["role"] == r for e in sanitized_events)] + sorted({e["role"] for e in sanitized_events}))
    )
    resources = sorted({e["resource"] for e in sanitized_events})

    matrix: dict[str, dict[str, dict[str, Any]]] = {}
    for res in resources:
        matrix[res] = {}
        for role in observed_roles:
            matches = [e for e in sanitized_events if e["resource"] == res and e["role"] == role]
            if not matches:
                matrix[res][role] = {"verdict": "UNOBSERVED", "count": 0, "statuses": [], "evidenceIds": []}
                continue
            has_ok = any(m["allowed"] for m in matches)
            has_deny = any(m["status"] in (401, 403) for m in matches)
            verdict = "MIXED" if (has_ok and has_deny) else "ALLOWED" if has_ok else "DENIED"
            matrix[res][role] = {
                "verdict": verdict,
                "count": len(matches),
                "statuses": sorted({m["status"] for m in matches}),
                "evidenceIds": [m["id"] for m in matches],
            }

    # ---------- Passive Verification & Reasoning ----------
    findings: list[dict[str, Any]] = []
    flagged_tb: set[str] = set()
    observed_tb: set[str] = set()

    for res in resources:
        if "/admin" in res:
            observed_tb.add("TB-01")
            for role in observed_roles:
                if role != "admin" and matrix[res][role]["verdict"] in {"ALLOWED", "MIXED"}:
                    flagged_tb.add("TB-01")
                    findings.append(
                        {
                            "id": f"GOLD-ROLE-{hashlib.md5((res + role).encode()).hexdigest()[:6]}",
                            "source": "GHOSTTRACE",
                            "title": f"Privilege boundary leak: '{role}' allowed on {res}",
                            "severity": "critical",
                            "status": "Verified",
                            "category": "Privilege Isolation",
                            "resource": res,
                            "description": f"Role '{role}' received {matrix[res][role]['statuses']} on administrative resource {res}.",
                            "evidenceIds": matrix[res][role]["evidenceIds"],
                            "checkId": "TB-01",
                        }
                    )
        if "/seller" in res:
            observed_tb.add("TB-01")
            for role in ("anonymous", "authenticated", "customer"):
                if role in matrix[res] and matrix[res][role]["verdict"] in {"ALLOWED", "MIXED"}:
                    flagged_tb.add("TB-01")
                    findings.append(
                        {
                            "id": f"GOLD-SELLER-{hashlib.md5((res + role).encode()).hexdigest()[:6]}",
                            "source": "GHOSTTRACE",
                            "title": f"Cross-role access: '{role}' permitted on seller route {res}",
                            "severity": "high",
                            "status": "Verified",
                            "category": "Privilege Isolation",
                            "resource": res,
                            "description": f"Role '{role}' accessed {res} without a 401/403 denial.",
                            "evidenceIds": matrix[res][role]["evidenceIds"],
                            "checkId": "TB-01",
                        }
                    )

        if "{id}" in res:
            observed_tb.add("TB-02")
            non_admin_ok = [e for e in sanitized_events if e["resource"] == res and e["role"] != "admin" and e["allowed"]]
            actors = {e["actor"] for e in non_admin_ok}
            if len(actors) >= 2 or any(e["role"] == "anonymous" for e in non_admin_ok):
                flagged_tb.add("TB-02")
                findings.append(
                    {
                        "id": f"GOLD-IDOR-{hashlib.md5(res.encode()).hexdigest()[:6]}",
                        "source": "GHOSTTRACE",
                        "title": f"Potential IDOR / weak object ownership on {res}",
                        "severity": "high",
                        "status": "Observed",
                        "category": "Access Control",
                        "resource": res,
                        "description": f"Parameterized route {res} returned HTTP 2xx to anonymous or multiple distinct actors.",
                        "evidenceIds": [e["id"] for e in non_admin_ok[:5]],
                        "checkId": "TB-02",
                    }
                )

        if any(k in res.lower() for k in ("openapi.json", "swagger.json", "/.env", "/.git")):
            ok_specs = [e for e in sanitized_events if e["resource"] == res and e["allowed"]]
            if ok_specs:
                observed_tb.add("TB-05")
                flagged_tb.add("TB-05")
                findings.append(
                    {
                        "id": f"GOLD-SPEC-{hashlib.md5(res.encode()).hexdigest()[:6]}",
                        "source": "Passive Crawler",
                        "title": f"Publicly accessible schema/metadata endpoint {res}",
                        "severity": "medium",
                        "status": "Verified",
                        "category": "Trace & Header Hygiene",
                        "resource": res,
                        "description": f"Anonymous request to {res} returned HTTP {ok_specs[0]['status']}, exposing internal API contracts or metadata.",
                        "evidenceIds": [e["id"] for e in ok_specs],
                        "checkId": "TB-05",
                    }
                )

    for wf in syntrix_workflows:
        if "checkout" in wf["steps"] or "cart" in wf["steps"]:
            observed_tb.add("TB-03")
        if "checkout" in wf["steps"] and "cart" not in wf["steps"]:
            flagged_tb.add("TB-03")
            findings.append(
                {
                    "id": f"GOLD-SYN-SKIP-{hashlib.md5(wf['actor'].encode()).hexdigest()[:6]}",
                    "source": "SYNTRIX",
                    "title": f"Workflow state skip: '{wf['actor']}' reached checkout without cart",
                    "severity": "high",
                    "status": "Verified",
                    "category": "Workflow Integrity",
                    "resource": "/api/checkout",
                    "description": f"Actor '{wf['actor']}' reached checkout ({' -> '.join(wf['steps'])}) without an observed cart step.",
                    "evidenceIds": wf["eventIds"][:4],
                    "checkId": "TB-03",
                }
            )

        redeem_evs = [e for e in sanitized_events if e["actor"] == wf["actor"] and e["step"] == "gift_card_redeem"]
        if redeem_evs:
            observed_tb.add("TB-04")
        redeem_ok = [e for e in redeem_evs if e["allowed"]]
        if len(redeem_ok) >= 2:
            flagged_tb.add("TB-04")
            findings.append(
                {
                    "id": f"GOLD-SYN-REDEEM-{hashlib.md5(wf['actor'].encode()).hexdigest()[:6]}",
                    "source": "SYNTRIX",
                    "title": f"Repeated redemption ({len(redeem_ok)}×) by '{wf['actor']}'",
                    "severity": "high",
                    "status": "Verified",
                    "category": "Business Logic",
                    "resource": redeem_ok[0]["resource"],
                    "description": f"Observed {len(redeem_ok)} successful redemptions in sequence without idempotency rejection.",
                    "evidenceIds": [e["id"] for e in redeem_ok],
                    "checkId": "TB-04",
                }
            )

    leaky = [e for e in sanitized_events if e["rawHadSensitiveData"]]
    observed_tb.add("TB-05")
    if leaky:
        flagged_tb.add("TB-05")
        findings.append(
            {
                "id": "GOLD-HYGIENE-01",
                "source": "Observer Sanitizer",
                "title": f"Sensitive auth/PII values stripped from {len(leaky)} event(s)",
                "severity": "medium",
                "status": "Verified",
                "category": "Trace & Header Hygiene",
                "resource": leaky[0]["resource"],
                "description": f"Sanitizer masked {redaction_stats['secrets']} secret field(s), {redaction_stats['tokens']} token(s), and {redaction_stats['emails']} email(s) before modeling.",
                "evidenceIds": [e["id"] for e in leaky[:5]],
                "checkId": "TB-05",
            }
        )

    imported = _parse_external_findings(external_findings_raw, redaction_stats)
    findings.extend(imported)

    # ---------- Unified Intelligence Graph ----------
    nodes: list[dict[str, str]] = []
    edges: list[dict[str, str]] = []
    seen_nodes: set[str] = set()

    def _add_node(nid: str, label: str, kind: str) -> None:
        if nid not in seen_nodes:
            seen_nodes.add(nid)
            nodes.append({"id": nid, "label": label, "kind": kind})

    for role in observed_roles:
        _add_node(f"role:{role}", role, "role")
    for res in resources:
        _add_node(f"res:{res}", res, "resource")
    for tr in transition_counts.values():
        _add_node(f"step:{tr['from']}", tr["from"], "workflow")
        _add_node(f"step:{tr['to']}", tr["to"], "workflow")
        edges.append({"from": f"step:{tr['from']}", "to": f"step:{tr['to']}", "label": f"×{tr['count']}"})
    for ev in sanitized_events:
        _add_node(f"step:{ev['step']}", ev["step"], "workflow")
        edges.append({"from": f"role:{ev['role']}", "to": f"step:{ev['step']}", "label": ev["method"]})
        edges.append({"from": f"step:{ev['step']}", "to": f"res:{ev['resource']}", "label": str(ev["status"])})
    for f in findings:
        _add_node(f"find:{f['id']}", f["title"][:44], "finding")
        if f.get("resource"):
            _add_node(f"res:{f['resource']}", f["resource"], "resource")
            edges.append({"from": f"find:{f['id']}", "to": f"res:{f['resource']}", "label": f["severity"]})

    uniq_edges = []
    seen_edges: set[tuple[str, str, str]] = set()
    for ed in edges:
        k = (ed["from"], ed["to"], ed["label"])
        if k not in seen_edges:
            seen_edges.add(k)
            uniq_edges.append(ed)

    # ---------- Trust-Boundary Coverage & Hygiene Scorecard ----------
    score_items = []
    passed_count = 0
    flagged_count = 0
    for chk in TRUST_BOUNDARY_CHECKS:
        cid = chk["id"]
        if cid in flagged_tb:
            verdict = "FLAGGED"
            flagged_count += 1
        elif cid in observed_tb:
            verdict = "PASS"
            passed_count += 1
        else:
            verdict = "UNOBSERVED"
        score_items.append({**chk, "status": verdict})

    # Hygiene posture score (starts at 100, deducts for real boundary flags observed)
    deduction = sum(25 if f["severity"] == "critical" else 15 if f["severity"] == "high" else 5 for f in findings)
    hygiene_score = max(0, 100 - deduction)

    ai_summary = await _synthesize_gemini_reasoning(effective_target, len(sanitized_events), observed_roles, findings)

    # ---------- Multi-Format Exports (Markdown, HTML, CSV) ----------
    md_lines = [
        f"# Traffic Analyzer & Trust-Boundary Report — `{effective_target}`",
        "",
        f"- **Input Mode:** {'Live Public URL Crawl' if input_mode == 'url' else 'HTTP Trace / HAR / Access Log'}",
        f"- **Events Observed & Sanitized:** {len(sanitized_events)}",
        f"- **Redactions Applied:** {sum(redaction_stats.values())} ({redaction_stats})",
        f"- **SYNTRIX Workflows:** {len(syntrix_workflows)} · **Candidate Rules:** {len(candidate_rules)}",
        f"- **GHOSTTRACE Roles:** {', '.join(observed_roles)} · **Resources:** {len(resources)}",
        f"- **Trust-Boundary Posture Score:** {hygiene_score}/100 ({flagged_count} flagged, {passed_count} passed)",
        "",
        "## Findings",
        "",
    ]
    if not findings:
        md_lines.append("- No trust-boundary violations or trace leaks flagged across the observed session.")
    for f in findings:
        md_lines.append(f"- **[{f['severity'].upper()} · {f['status']}] {f['title']}** (`{f['source']}` @ `{f['resource']}`): {f['description']}")
    md_report = "\n".join(md_lines)

    csv_buf = io.StringIO()
    writer = csv.writer(csv_buf)
    writer.writerow(["ID", "Source", "Severity", "Status", "Category", "Resource", "Title", "Description"])
    for f in findings:
        writer.writerow([f["id"], f["source"], f["severity"], f["status"], f["category"], f["resource"], f["title"], f["description"]])
    csv_report = csv_buf.getvalue()

    html_rows = "\n".join(
        f"<tr><td>{html.escape(f['id'])}</td><td>{html.escape(f['severity'].upper())}</td><td>{html.escape(f['status'])}</td><td>{html.escape(f['resource'])}</td><td>{html.escape(f['title'])}</td></tr>"
        for f in findings
    )
    html_report = (
        f"<!doctype html><html><head><meta charset='utf-8'><title>Traffic Analyzer Report</title>"
        f"<style>body{{font-family:system-ui,sans-serif;background:#09090b;color:#e4e4e7;padding:32px}}"
        f"table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #27272a;padding:8px;text-align:left;font-size:13px}}"
        f"th{{background:#18181b;color:#f87171}}</style></head><body>"
        f"<h1>Traffic Analyzer Report — {html.escape(effective_target)}</h1>"
        f"<p>Events: {len(sanitized_events)} · Posture Score: {hygiene_score}/100</p>"
        f"<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Resource</th><th>Title</th></tr></thead>"
        f"<tbody>{html_rows or '<tr><td colspan=5>No violations flagged.</td></tr>'}</tbody></table></body></html>"
    )

    return {
        "target": effective_target,
        "inputMode": input_mode,
        "sanitization": {
            "eventCount": len(sanitized_events),
            **redaction_stats,
            "totalRedacted": sum(redaction_stats.values()),
        },
        "events": sanitized_events,
        "syntrix": {
            "workflows": syntrix_workflows,
            "transitions": list(transition_counts.values()),
            "candidateRules": candidate_rules,
        },
        "ghosttrace": {
            "roles": observed_roles,
            "resources": resources,
            "matrix": matrix,
        },
        "graph": {
            "nodes": nodes,
            "edges": uniq_edges,
        },
        "findings": findings,
        "aiSummary": ai_summary,
        "scorecard": {
            "score": hygiene_score,
            "passedCount": passed_count,
            "flaggedCount": flagged_count,
            "totalChecks": len(TRUST_BOUNDARY_CHECKS),
            "checks": score_items,
        },
        "exports": {
            "markdown": md_report,
            "csv": csv_report,
            "html": html_report,
        },
    }
