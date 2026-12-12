"""RedLoop Security Copilot — Cross-module plain-English findings explainer & triage assistant.

Reads structured findings snapshots from:
- AppSec Scanner (SAST, OSV dependencies, HTTP/TLS live probe, GitHub posture)
- Forensics Lab (logs/PCAPs, MITRE ATT&CK rules, IOCs, attack chains)
- Traffic Analyzer (SYNTRIX workflows, GHOSTTRACE permissions, trust-boundary scorecard)
- Detection Lab (purple-team Sigma simulation results)
- Live Browser Page Header Audit (Electron WebContentsView live inspection)

Supports Anthropic Claude or Gemini when API keys are set, with a full deterministic
offline cross-module reasoner so it works out of the box with zero API keys.
"""

from __future__ import annotations

import json
import os
from typing import Any

import httpx
from anthropic import AsyncAnthropic


def _summarize_context_plain_english(question: str, context: dict[str, Any]) -> dict[str, Any]:
    q_lower = question.lower()
    sections: list[str] = []
    priorities: list[dict[str, str]] = []
    modules_used: list[str] = []

    scanner = context.get("scanner")
    forensics = context.get("forensics")
    traffic = context.get("traffic")
    detection = context.get("detection")
    active_page = context.get("activePage")

    # 1. Active Browser Page Security Headers
    if active_page and isinstance(active_page, dict) and active_page.get("url"):
        modules_used.append("Live Browser HUD")
        grade = active_page.get("grade", "?")
        missing = active_page.get("missingHeaders") or []
        issues = active_page.get("issues") or []
        sections.append(
            f"### Live Browser Tab (`{active_page.get('url')}`)\n"
            f"- **Header Grade:** `{grade}` (score {active_page.get('score', 0)}/100)\n"
            + (f"- **Missing Security Headers:** {', '.join(missing)}\n" if missing else "- **Security Headers:** All core headers present.\n")
            + (f"- **Notable Observations:** {'; '.join(issues[:4])}\n" if issues else "")
        )
        if missing:
            priorities.append({
                "severity": "medium",
                "source": "Browser HUD",
                "title": f"Missing HTTP headers on {active_page.get('url')}",
                "action": f"Add {', '.join(missing[:3])} at the reverse proxy or app middleware.",
            })

    # 2. AppSec Scanner
    if scanner and isinstance(scanner, dict):
        modules_used.append("AppSec Scanner")
        findings = scanner.get("findings") or []
        policy = scanner.get("policy") or {}
        target = scanner.get("target") or "target"
        crit_high = [
            f for f in findings
            if str(f.get("severity", "")).lower() in ("critical", "high")
        ]
        sections.append(
            f"### AppSec Scanner (`{target}` · {scanner.get('mode', 'scan')})\n"
            f"- **Release Gate:** `{policy.get('status', 'N/A')}` (risk score `{policy.get('score', 0)}/100`, total findings: `{len(findings)}`)\n"
            f"- **Critical/High Findings:** `{len(crit_high)}`"
        )
        for f in crit_high[:4]:
            title = f.get("title") or f.get("id") or "Security finding"
            cwe = f.get("cwe") or ""
            fix = f.get("remediation") or f.get("description") or "Review and remediate the affected symbol or dependency."
            sections.append(f"  - **[{str(f.get('severity', 'high')).upper()}] {title}** {f'({cwe})' if cwe else ''}: {fix}")
            priorities.append({
                "severity": str(f.get("severity", "high")).lower(),
                "source": "AppSec Scanner",
                "title": title,
                "action": str(fix)[:180],
            })

    # 3. Forensics Lab
    if forensics and isinstance(forensics, dict):
        modules_used.append("Forensics Lab")
        mitre = forensics.get("mitre") or []
        iocs = forensics.get("iocs") or []
        chains = forensics.get("chains") or []
        sections.append(
            f"### Forensics Lab (`{forensics.get('filename', 'evidence')}`)\n"
            f"- **Events Parsed:** `{forensics.get('eventCount', 0)}` | **Attack Chains:** `{len(chains)}` | **MITRE Techniques:** `{len(mitre)}` | **IOCs:** `{len(iocs)}`"
        )
        if mitre:
            top_m = ", ".join(f"{m.get('id')} ({m.get('name')})" for m in mitre[:4])
            sections.append(f"  - **Detected Tactics/Techniques:** {top_m}")
            priorities.append({
                "severity": "high",
                "source": "Forensics Lab",
                "title": f"MITRE activity observed: {top_m}",
                "action": "Contain impacted hosts/accounts, block flagged external IPs, and preserve SHA-256 chain of custody.",
            })
        if chains:
            sections.append(f"  - **Primary Chain:** {chains[0].get('summary') or chains[0].get('title') or 'Multi-stage sequence detected'}")

    # 4. Traffic Analyzer
    if traffic and isinstance(traffic, dict):
        modules_used.append("Traffic Analyzer")
        sc = traffic.get("scorecard") or {}
        t_findings = traffic.get("findings") or []
        sections.append(
            f"### Traffic Analyzer (`{traffic.get('target', 'session')}` · {traffic.get('inputMode', 'trace')})\n"
            f"- **Trust-Boundary Score:** `{sc.get('score', 0)}/100` (Passed `{sc.get('passedCount', 0)}` / Flagged `{sc.get('flaggedCount', 0)}`)\n"
            f"- **Boundary Findings:** `{len(t_findings)}`"
        )
        for tf in t_findings[:4]:
            title = tf.get("title") or "Boundary gap"
            desc = tf.get("description") or "Enforce authorization checks before returning resource data."
            sections.append(f"  - **[{str(tf.get('severity', 'medium')).upper()}] {title}**: {desc}")
            priorities.append({
                "severity": str(tf.get("severity", "medium")).lower(),
                "source": "Traffic Analyzer",
                "title": title,
                "action": str(desc)[:180],
            })

    # 5. Detection Lab
    if detection and isinstance(detection, dict):
        modules_used.append("Detection Lab")
        v = detection.get("verifier") or {}
        sections.append(
            f"### Detection Lab (`{detection.get('technique', 'campaign')}`)\n"
            f"- **Sigma Rule Score:** `{v.get('score', 'N/A')}` (TP rate: `{v.get('tp_rate', 0)}`, FP rate: `{v.get('fp_rate', 0)}`)"
        )

    if not modules_used:
        return {
            "mode": "local-reasoner",
            "modulesUsed": [],
            "answer": (
                "No scan or capture data is loaded yet across RedLoop's workspaces.\n\n"
                "**Quick way to get started:**\n"
                "1. Open any website in a browser tab (or click **Live Capture** in the toolbar and browse) to inspect headers & capture traffic.\n"
                "2. Run a code, dependency, or URL scan in **AppSec Scanner**.\n"
                "3. Upload a `.log` or `.pcap` file in **Forensics Lab**, or pipe captured traffic into **Traffic Analyzer**.\n\n"
                "Once any module has results, ask me to summarize risks, prioritize fixes, or explain any finding in plain English."
            ),
            "priorities": [],
        }

    # Sort priorities by severity
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    priorities.sort(key=lambda p: sev_rank.get(p["severity"], 5))

    intro = f"Here is a plain-English security breakdown across **{', '.join(modules_used)}**"
    if "fix" in q_lower or "first" in q_lower or "priorit" in q_lower or "remediat" in q_lower:
        intro = f"Here are the **top prioritized fixes** across **{', '.join(modules_used)}**"
    elif "explain" in q_lower or "summary" in q_lower or "overview" in q_lower:
        intro = f"Here is a plain-English **cross-module summary** across **{', '.join(modules_used)}**"

    priority_block = ""
    if priorities:
        lines = ["### Recommended Action Order"]
        for idx, p in enumerate(priorities[:5], start=1):
            lines.append(f"{idx}. **[{p['severity'].upper()} · {p['source']}] {p['title']}** — {p['action']}")
        priority_block = "\n".join(lines)

    answer = "\n\n".join([intro, *sections, *( [priority_block] if priority_block else [] )])
    return {
        "mode": "local-reasoner",
        "modulesUsed": modules_used,
        "answer": answer,
        "priorities": priorities[:6],
    }


async def ask_security_copilot(question: str, context: dict[str, Any]) -> dict[str, Any]:
    q = (question or "").strip()
    if not q:
        raise ValueError("Ask a security question to analyze your workspace findings.")

    # Always compute structured baseline first (fast, deterministic, offline-safe)
    baseline = _summarize_context_plain_english(q, context)

    # Compact context JSON for optional LLM enrichment
    compact_ctx = json.dumps(context, default=str)[:14_000]
    system_prompt = (
        "You are RedLoop Security Copilot, a senior application security and browser security engineer. "
        "Explain findings from RedLoop's AppSec Scanner, Forensics Lab, Traffic Analyzer, Detection Lab, "
        "and Live Browser Header Inspector clearly in plain English. Always cite exact CWE/MITRE IDs or "
        "routes present in the context, prioritize by real exploitability, and give concrete remediation steps."
    )

    anthropic_key = (os.environ.get("ANTHROPIC_API_KEY") or "").strip()
    if anthropic_key:
        try:
            client = AsyncAnthropic(api_key=anthropic_key)
            resp = await client.messages.create(
                model=os.environ.get("EXPLAINER_MODEL", "claude-haiku-4-5"),
                max_tokens=900,
                system=system_prompt,
                messages=[
                    {
                        "role": "user",
                        "content": f"Question: {q}\n\nActive RedLoop Workspace Context:\n{compact_ctx}",
                    }
                ],
            )
            text = "".join(b.text for b in resp.content if getattr(b, "type", "") == "text").strip()
            if text:
                baseline["mode"] = "claude"
                baseline["answer"] = text
                return baseline
        except Exception:
            pass

    gemini_key = (os.environ.get("GEMINI_API_KEY") or "").strip()
    if gemini_key:
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                r = await client.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent?key={gemini_key}",
                    json={
                        "contents": [
                            {
                                "parts": [
                                    {
                                        "text": f"{system_prompt}\n\nQuestion: {q}\n\nActive RedLoop Workspace Context:\n{compact_ctx}"
                                    }
                                ]
                            }
                        ]
                    },
                )
                if r.status_code == 200:
                    candidates = r.json().get("candidates") or []
                    parts = ((candidates[0].get("content") or {}).get("parts") or []) if candidates else []
                    text = "".join(str(p.get("text") or "") for p in parts).strip()
                    if text:
                        baseline["mode"] = "gemini"
                        baseline["answer"] = text
                        return baseline
        except Exception:
            pass

    return baseline
