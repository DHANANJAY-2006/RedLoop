"""Red-Gold behavioral modeling, access-boundary, and passive verification engine.

Implements:
- Observer & Sanitizer: strips passwords, cookies, Bearer tokens, API keys,
  emails, and raw sensitive payloads from recorded HTTP traces or imported tool
  outputs before analysis.
- SYNTRIX: reconstructs multi-step stateful workflows and infers candidate
  business rules tagged with exact evidence event IDs.
- GHOSTTRACE: builds a Role × Normalized-Resource matrix (ALLOWED / DENIED /
  MIXED / UNOBSERVED).
- Unified Intelligence Graph: merges roles, workflows, resources, and findings
  into nodes + edges.
- Reasoning & Passive Verification: flags access-control and workflow-state
  anomalies strictly from recorded evidence, computes Northstar benchmark
  coverage, and builds JSON / Markdown / HTML / CSV exports.
"""

from __future__ import annotations

import csv
import hashlib
import html
import io
import json
import re
from typing import Any

SENSITIVE_KEY_RE = re.compile(
    r"(password|passwd|pwd|cookie|set-cookie|authorization|token|secret|api[_-]?key|session)",
    re.I,
)
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.I)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")

NORTHSTAR_BENCHMARK_CATALOG: tuple[dict[str, str], ...] = (
    {"id": "NS-01", "category": "Access Control", "label": "Cross-role / IDOR order access"},
    {"id": "NS-02", "category": "Role Boundary", "label": "Privilege leak into seller/admin API"},
    {"id": "NS-03", "category": "Workflow Integrity", "label": "Checkout / state sequence bypass"},
    {"id": "NS-04", "category": "Business Logic", "label": "Repeated gift-card or coupon redemption"},
    {"id": "NS-05", "category": "Data Hygiene", "label": "Sensitive token / email exposure in trace"},
)


def _sanitize_text(text: str, stats: dict[str, int]) -> str:
    if not text:
        return ""
    out = text
    out, n_bearer = BEARER_RE.subn(r"\1[REDACTED_TOKEN]", out)
    out, n_jwt = JWT_RE.subn("[REDACTED_JWT]", out)
    out, n_email = EMAIL_RE.subn("[REDACTED_EMAIL]", out)
    # Redact password=... or token=... in query/form bodies
    out, n_kv = re.subn(
        r"((?:password|passwd|token|secret|cookie|api_key)=)([^&\s]+)",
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
        if re.fullmatch(r"\d+|[0-9a-fA-F\-]{8,}|ord-\d+|usr-\d+|gc-\w+", seg):
            segments.append("{id}")
        else:
            segments.append(seg)
    return "/" + "/".join(segments)


def _parse_trace_events(raw_trace: str) -> list[dict[str, Any]]:
    stripped = raw_trace.strip()
    items: list[dict[str, Any]] = []
    if stripped.startswith("["):
        data = json.loads(stripped)
        if isinstance(data, list):
            items = [x for x in data if isinstance(x, dict)]
    elif stripped.startswith("{"):
        try:
            obj = json.loads(stripped)
            if isinstance(obj, dict):
                if isinstance(obj.get("log"), dict) and isinstance(obj["log"].get("entries"), list):
                    # HAR format support
                    for idx, entry in enumerate(obj["log"]["entries"], start=1):
                        req = entry.get("request") or {}
                        resp = entry.get("response") or {}
                        url = str(req.get("url") or "/")
                        path = "/" + url.split("://", 1)[-1].split("/", 1)[-1] if "://" in url else url
                        items.append(
                            {
                                "id": f"har-{idx}",
                                "ts": entry.get("startedDateTime", ""),
                                "role": "customer",
                                "method": req.get("method", "GET"),
                                "path": path,
                                "status": resp.get("status", 200),
                            }
                        )
                elif isinstance(obj.get("events"), list):
                    items = [x for x in obj["events"] if isinstance(x, dict)]
                else:
                    items = [obj]
        except json.JSONDecodeError:
            for ln in stripped.splitlines():
                if ln.strip():
                    items.append(json.loads(ln))
    else:
        for ln in stripped.splitlines():
            s = ln.strip()
            if not s:
                continue
            if s.startswith("{"):
                items.append(json.loads(s))
                continue
            # Simple line syntax: ROLE METHOD PATH STATUS [step]
            parts = s.split()
            if len(parts) >= 4:
                items.append(
                    {
                        "role": parts[0],
                        "method": parts[1].upper(),
                        "path": parts[2],
                        "status": int(parts[3]) if parts[3].isdigit() else 200,
                        "step": parts[4] if len(parts) > 4 else "",
                    }
                )
    return items


def _parse_external_findings(raw_import: str | None, stats: dict[str, int]) -> list[dict[str, Any]]:
    if not raw_import or not raw_import.strip():
        return []
    try:
        data = json.loads(raw_import)
    except json.JSONDecodeError:
        return []

    imported: list[dict[str, Any]] = []
    # SARIF 2.1.0 (Semgrep / Red-Shield)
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

    # Trivy JSON (Results[].Vulnerabilities[])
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

    # OWASP ZAP / Burp style list or {alerts: [...]} / {issues: [...]}
    alerts = []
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
    if "cart" in norm:
        return "cart"
    if "checkout" in norm:
        return "checkout"
    if "gift" in norm or "redeem" in norm or "coupon" in norm:
        return "gift_card_redeem"
    if "return" in norm or "cancel" in norm or "refund" in norm:
        return "return_cancel"
    if "login" in norm or "auth" in norm:
        return "authenticate"
    if "admin" in norm:
        return "admin_action"
    if "seller" in norm:
        return "seller_action"
    if "order" in norm:
        return "order_view"
    return "browse"


def analyze_gold_session(
    *,
    target_name: str = "Northstar Market (http://127.0.0.1:4173)",
    raw_trace: str,
    external_findings_raw: str | None = None,
) -> dict[str, Any]:
    raw_items = _parse_trace_events(raw_trace)
    if not raw_items:
        raise ValueError("Provide at least one HTTP trace event or HAR entry.")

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
        role = str(clean_item.get("role") or "anonymous").lower()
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

    # Candidate business rules inferred from observed evidence
    candidate_rules: list[dict[str, Any]] = []
    steps_seen = {e["step"] for e in sanitized_events}
    if "cart" in steps_seen and "checkout" in steps_seen:
        ev_ids = [e["id"] for e in sanitized_events if e["step"] in {"cart", "checkout"}]
        candidate_rules.append(
            {
                "id": "RULE-SYN-01",
                "rule": "Checkout requires an active cart session before order creation.",
                "evidenceIds": ev_ids[:4],
                "confidence": "high",
            }
        )
    if "gift_card_redeem" in steps_seen:
        ev_ids = [e["id"] for e in sanitized_events if e["step"] == "gift_card_redeem"]
        candidate_rules.append(
            {
                "id": "RULE-SYN-02",
                "rule": "Gift card redemption must be idempotent (single-use per code/order).",
                "evidenceIds": ev_ids[:4],
                "confidence": "high",
            }
        )
    if "return_cancel" in steps_seen:
        ev_ids = [e["id"] for e in sanitized_events if e["step"] == "return_cancel"]
        candidate_rules.append(
            {
                "id": "RULE-SYN-03",
                "rule": "Order return/cancel only permitted by owning customer on non-finalized state.",
                "evidenceIds": ev_ids[:4],
                "confidence": "medium",
            }
        )
    if any("/admin" in e["resource"] for e in sanitized_events):
        ev_ids = [e["id"] for e in sanitized_events if "/admin" in e["resource"]]
        candidate_rules.append(
            {
                "id": "RULE-SYN-04",
                "rule": "Administrative routes (/api/admin/*) must deny anonymous, customer, and seller roles.",
                "evidenceIds": ev_ids[:4],
                "confidence": "high",
            }
        )

    # ---------- GHOSTTRACE: Role × Resource Matrix ----------
    roles_order = ["anonymous", "customer", "seller", "admin"]
    observed_roles = list(dict.fromkeys([r for r in roles_order if any(e["role"] == r for e in sanitized_events)] + sorted({e["role"] for e in sanitized_events})))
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
    matched_bench: set[str] = set()

    # 1. Role boundary checks (/admin and /seller accessed by lower roles)
    for res in resources:
        if "/admin" in res:
            for role in observed_roles:
                if role != "admin" and matrix[res][role]["verdict"] in {"ALLOWED", "MIXED"}:
                    matched_bench.add("NS-02")
                    findings.append(
                        {
                            "id": f"GOLD-ROLE-{hashlib.md5((res + role).encode()).hexdigest()[:6]}",
                            "source": "GHOSTTRACE",
                            "title": f"Privilege boundary leak: '{role}' allowed on {res}",
                            "severity": "critical",
                            "status": "Verified",
                            "category": "Role Boundary",
                            "resource": res,
                            "description": f"Role '{role}' received HTTP 2xx on administrative resource {res} (statuses {matrix[res][role]['statuses']}).",
                            "evidenceIds": matrix[res][role]["evidenceIds"],
                            "benchmarkId": "NS-02",
                        }
                    )
        if "/seller" in res:
            for role in ("anonymous", "customer"):
                if role in matrix[res] and matrix[res][role]["verdict"] in {"ALLOWED", "MIXED"}:
                    matched_bench.add("NS-02")
                    findings.append(
                        {
                            "id": f"GOLD-SELLER-{hashlib.md5((res + role).encode()).hexdigest()[:6]}",
                            "source": "GHOSTTRACE",
                            "title": f"Cross-role access: '{role}' permitted on seller route {res}",
                            "severity": "high",
                            "status": "Verified",
                            "category": "Role Boundary",
                            "resource": res,
                            "description": f"Non-seller role '{role}' observed accessing {res} without 401/403 denial.",
                            "evidenceIds": matrix[res][role]["evidenceIds"],
                            "benchmarkId": "NS-02",
                        }
                    )

    # 2. Cross-actor / IDOR pattern (same parameterized /{id} resource accessed by multiple non-admin actors or anonymous)
    for res in resources:
        if "{id}" in res and "order" in res:
            non_admin_ok = [e for e in sanitized_events if e["resource"] == res and e["role"] != "admin" and e["allowed"]]
            actors = {e["actor"] for e in non_admin_ok}
            if len(actors) >= 2 or any(e["role"] == "anonymous" for e in non_admin_ok) or any("other" in e["note"].lower() or "idor" in e["note"].lower() for e in non_admin_ok):
                matched_bench.add("NS-01")
                findings.append(
                    {
                        "id": "GOLD-IDOR-01",
                        "source": "GHOSTTRACE",
                        "title": f"Potential IDOR / missing ownership enforcement on {res}",
                        "severity": "high",
                        "status": "Observed",
                        "category": "Access Control",
                        "resource": res,
                        "description": f"Resource {res} returned HTTP 2xx across unprivileged/cross-actor sessions without ownership rejection.",
                        "evidenceIds": [e["id"] for e in non_admin_ok[:5]],
                        "benchmarkId": "NS-01",
                    }
                )

    # 3. Workflow state skip (checkout without prior cart in same actor)
    for wf in syntrix_workflows:
        if "checkout" in wf["steps"] and "cart" not in wf["steps"]:
            matched_bench.add("NS-03")
            findings.append(
                {
                    "id": f"GOLD-SYN-SKIP-{wf['actor']}",
                    "source": "SYNTRIX",
                    "title": f"Workflow state skip: '{wf['actor']}' reached checkout without cart",
                    "severity": "high",
                    "status": "Verified",
                    "category": "Workflow Integrity",
                    "resource": "/api/checkout",
                    "description": f"Actor '{wf['actor']}' transitioned directly to checkout ({' -> '.join(wf['steps'])}) without an observed cart step.",
                    "evidenceIds": wf["eventIds"][:4],
                    "benchmarkId": "NS-03",
                }
            )

        # 4. Repeated gift-card redeem
        redeem_evs = [e for e in sanitized_events if e["actor"] == wf["actor"] and e["step"] == "gift_card_redeem" and e["allowed"]]
        if len(redeem_evs) >= 2:
            matched_bench.add("NS-04")
            findings.append(
                {
                    "id": f"GOLD-SYN-REDEEM-{wf['actor']}",
                    "source": "SYNTRIX",
                    "title": f"Repeated gift-card / coupon redemption ({len(redeem_evs)}×) by '{wf['actor']}'",
                    "severity": "high",
                    "status": "Verified",
                    "category": "Business Logic",
                    "resource": redeem_evs[0]["resource"],
                    "description": f"Observed {len(redeem_evs)} successful gift-card redemptions in sequence without idempotency rejection.",
                    "evidenceIds": [e["id"] for e in redeem_evs],
                    "benchmarkId": "NS-04",
                }
            )

    # 5. Sensitive field hygiene in recorded payloads
    leaky = [e for e in sanitized_events if e["rawHadSensitiveData"]]
    if leaky:
        matched_bench.add("NS-05")
        findings.append(
            {
                "id": "GOLD-HYGIENE-01",
                "source": "Observer Sanitizer",
                "title": f"Sensitive auth/PII fields stripped from {len(leaky)} trace event(s)",
                "severity": "medium",
                "status": "Verified",
                "category": "Data Hygiene",
                "resource": leaky[0]["resource"],
                "description": f"Sanitizer masked {redaction_stats['secrets']} secret/cookie field(s), {redaction_stats['tokens']} token(s), and {redaction_stats['emails']} email(s) prior to persistence.",
                "evidenceIds": [e["id"] for e in leaky[:5]],
                "benchmarkId": "NS-05",
            }
        )

    # Merge any imported external tool findings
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

    # Dedupe edges
    uniq_edges = []
    seen_edges: set[tuple[str, str, str]] = set()
    for ed in edges:
        k = (ed["from"], ed["to"], ed["label"])
        if k not in seen_edges:
            seen_edges.add(k)
            uniq_edges.append(ed)

    # ---------- Benchmark Score ----------
    bench_results = [
        {**b, "detected": b["id"] in matched_bench}
        for b in NORTHSTAR_BENCHMARK_CATALOG
    ]
    bench_score = round((len(matched_bench) / len(NORTHSTAR_BENCHMARK_CATALOG)) * 100)

    # ---------- Multi-Format Exports (Markdown, HTML, CSV) ----------
    md_lines = [
        f"# Red-Gold Behavioral & Access-Boundary Report — `{target_name}`",
        "",
        f"- **Events Observed & Sanitized:** {len(sanitized_events)}",
        f"- **Redactions Applied:** {sum(redaction_stats.values())} ({redaction_stats})",
        f"- **SYNTRIX Workflows:** {len(syntrix_workflows)} · **Candidate Rules:** {len(candidate_rules)}",
        f"- **GHOSTTRACE Roles:** {', '.join(observed_roles)} · **Resources:** {len(resources)}",
        f"- **Northstar Benchmark Score:** {bench_score}% ({len(matched_bench)}/{len(NORTHSTAR_BENCHMARK_CATALOG)})",
        "",
        "## Findings",
        "",
    ]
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
        f"<!doctype html><html><head><meta charset='utf-8'><title>Red-Gold Report</title>"
        f"<style>body{{font-family:system-ui,sans-serif;background:#09090b;color:#e4e4e7;padding:32px}}"
        f"table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #27272a;padding:8px;text-align:left;font-size:13px}}"
        f"th{{background:#18181b;color:#f87171}}</style></head><body>"
        f"<h1>Red-Gold Report — {html.escape(target_name)}</h1>"
        f"<p>Events: {len(sanitized_events)} · Benchmark Coverage: {bench_score}%</p>"
        f"<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Resource</th><th>Title</th></tr></thead>"
        f"<tbody>{html_rows}</tbody></table></body></html>"
    )

    return {
        "target": target_name,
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
        "benchmark": {
            "score": bench_score,
            "detectedCount": len(matched_bench),
            "totalScenarios": len(NORTHSTAR_BENCHMARK_CATALOG),
            "scenarios": bench_results,
        },
        "exports": {
            "markdown": md_report,
            "csv": csv_report,
            "html": html_report,
        },
    }
