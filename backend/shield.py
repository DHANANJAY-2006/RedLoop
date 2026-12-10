"""Red-Shield security scanner & release evidence engine.

Implements static code auditing, OSV dependency & supply-chain scoring,
live HTTP blackbox/smoke probing (with SSRF guardrails + internal sandbox
support), GitHub repository posture auditing, policy-as-code gating, baseline
diffing, and SARIF 2.1.0 / CycloneDX / OpenVEX / Markdown fix-brief generation.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import re
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SARIF_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}


@dataclass(frozen=True)
class CodePattern:
    id: str
    title: str
    severity: str
    focus: str  # "breach" | "bug" | "all"
    min_depth: str  # "basic" | "major" | "deep"
    regex: re.Pattern[str]
    description: str
    remediation: str
    cwe: str


CODE_PATTERNS: tuple[CodePattern, ...] = (
    CodePattern(
        id="hardcoded-secret",
        title="Hardcoded secret or API key",
        severity="critical",
        focus="breach",
        min_depth="basic",
        regex=re.compile(r"""(api[_-]?key|secret|password|token|credential)\s*=\s*["'][A-Za-z0-9+/=_\-]{12,}["']""", re.I),
        description="A credential or API token appears hardcoded in source code.",
        remediation="Move secrets to environment variables or a secret manager and rotate exposed keys.",
        cwe="CWE-798",
    ),
    CodePattern(
        id="aws-key",
        title="AWS access key ID hardcoded",
        severity="critical",
        focus="breach",
        min_depth="basic",
        regex=re.compile(r"AKIA[0-9A-Z]{16}"),
        description="An AWS IAM access key ID is embedded in source code.",
        remediation="Revoke and rotate the IAM key immediately; use short-lived IAM roles instead.",
        cwe="CWE-798",
    ),
    CodePattern(
        id="private-key-pem",
        title="Private key material in source",
        severity="critical",
        focus="breach",
        min_depth="basic",
        regex=re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        description="A PEM-encoded private key is committed inside source code.",
        remediation="Remove the private key, rotate certificates, and inject keys via runtime secrets.",
        cwe="CWE-321",
    ),
    CodePattern(
        id="sql-fstring-or-concat",
        title="SQL query built via string interpolation / concatenation",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"""(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE).*(\{|\+|%\s*[a-zA-Z_(]|req\.|params\.|query\.|body\.|username|password)""", re.I),
        description="SQL statement appears dynamically constructed from variables or request input.",
        remediation="Use parameterized queries or bound ORM parameters instead of string interpolation.",
        cwe="CWE-89",
    ),
    CodePattern(
        id="eval-usage",
        title="Dynamic code execution via eval()",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"\beval\s*\("),
        description="eval() executes arbitrary expressions and enables RCE if untrusted data reaches it.",
        remediation="Replace eval() with safe parsing (JSON.parse or ast.literal_eval).",
        cwe="CWE-95",
    ),
    CodePattern(
        id="exec-shell",
        title="Shell command execution with shell=True or variable input",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"(subprocess\.(call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True|\bos\.(system|popen)\s*\(|\b(exec|execSync|spawnSync)\s*\([^)]*(\$|\+))"),
        description="OS command execution uses a shell or interpolated input, risking command injection.",
        remediation="Pass command arguments as an array with shell=False and validate inputs.",
        cwe="CWE-78",
    ),
    CodePattern(
        id="python-pickle-yaml",
        title="Unsafe deserialization (pickle / yaml.load / marshal)",
        severity="critical",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"(pickle\.loads?\s*\(|cPickle\.loads?\s*\(|marshal\.loads?\s*\(|yaml\.load\s*\([^,)]+\))"),
        description="Unsafe deserialization can instantiate arbitrary objects and execute code.",
        remediation="Use json.loads() or yaml.safe_load() for untrusted payloads.",
        cwe="CWE-502",
    ),
    CodePattern(
        id="path-traversal",
        title="Unvalidated file path join / read",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"(os\.path\.join|readFile|readFileSync|createReadStream|open)\s*\([^)]*(name|file|path|req\.|params\.|query\.|args)"),
        description="Filesystem access appears to join user-controlled paths without canonicalization.",
        remediation="Resolve the canonical path and verify it stays inside the allowed base directory.",
        cwe="CWE-22",
    ),
    CodePattern(
        id="cors-wildcard",
        title="Wildcard CORS policy",
        severity="high",
        focus="breach",
        min_depth="major",
        regex=re.compile(r"""Access-Control-Allow-Origin['":\s]+\*|allow_origins\s*=\s*\[\s*["']\*["']\s*\]"""),
        description="Wildcard CORS permits any origin to read responses across domains.",
        remediation="Restrict allowed origins to an explicit allowlist of trusted domains.",
        cwe="CWE-942",
    ),
    CodePattern(
        id="ssl-verify-disabled",
        title="TLS certificate verification disabled",
        severity="high",
        focus="breach",
        min_depth="major",
        regex=re.compile(r"rejectUnauthorized\s*:\s*false|verify\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", re.I),
        description="Disabling TLS verification exposes outbound traffic to man-in-the-middle interception.",
        remediation="Keep TLS certificate verification enabled and configure proper CA bundles.",
        cwe="CWE-295",
    ),
    CodePattern(
        id="prototype-pollution",
        title="Potential prototype pollution assignment",
        severity="high",
        focus="bug",
        min_depth="major",
        regex=re.compile(r"""\[['"]__proto__['"]\]|\.__proto__\s*=|Object\.prototype\["""),
        description="Direct assignment to __proto__ or Object.prototype enables prototype pollution.",
        remediation="Block __proto__/constructor keys and use Object.create(null) or Map.",
        cwe="CWE-1321",
    ),
    CodePattern(
        id="xss-dom-sink",
        title="Unsafe HTML sink (dangerouslySetInnerHTML / innerHTML)",
        severity="medium",
        focus="bug",
        min_depth="major",
        regex=re.compile(r"(dangerouslySetInnerHTML|\.innerHTML\s*=|document\.write\s*\()"),
        description="Writing unescaped HTML to the DOM can introduce Cross-Site Scripting (XSS).",
        remediation="Render text safely via framework bindings or sanitize with DOMPurify.",
        cwe="CWE-79",
    ),
    CodePattern(
        id="weak-crypto-random",
        title="Weak cryptography or non-CSPRNG token generation",
        severity="medium",
        focus="bug",
        min_depth="deep",
        regex=re.compile(r"(createHash\(['\"]md5['\"]\)|hashlib\.md5\(|Math\.random\(\).*(token|secret|key|nonce|session))", re.I),
        description="MD5 or Math.random() is unsuitable for security tokens or integrity checks.",
        remediation="Use SHA-256/bcrypt/argon2 and crypto.randomBytes() / secrets.token_urlsafe().",
        cwe="CWE-327",
    ),
    CodePattern(
        id="error-stack-exposed",
        title="Stack trace or raw exception returned to client",
        severity="medium",
        focus="breach",
        min_depth="deep",
        regex=re.compile(r"(res\.(send|json)\s*\([^)]*\.stack|Response\s*\(\s*f[\"'].*\{e\})"),
        description="Returning raw exceptions or stack traces leaks internal paths and query details.",
        remediation="Log error details server-side and return generic error responses to clients.",
        cwe="CWE-209",
    ),
)

DEPTH_RANK = {"basic": 0, "major": 1, "deep": 2}


def _fingerprint(parts: list[str]) -> str:
    raw = "|".join(parts)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _make_finding(
    *,
    fid: str,
    title: str,
    severity: str,
    category: str,
    description: str,
    remediation: str,
    triage: str = "show",
    confidence: str = "high",
    evidence_strength: str = "confirmed",
    file: str | None = None,
    line: int | None = None,
    snippet: str | None = None,
    package_name: str | None = None,
    package_version: str | None = None,
    fixed_version: str | None = None,
    references: list[str] | None = None,
    cwe: str | None = None,
) -> dict[str, Any]:
    fp = _fingerprint([fid, file or "", str(line or ""), package_name or "", snippet or title])
    return {
        "id": fid,
        "fingerprint": fp,
        "title": title,
        "severity": severity,
        "category": category,
        "triage": triage,
        "confidence": confidence,
        "evidence_strength": evidence_strength,
        "description": description,
        "remediation": remediation,
        "file": file,
        "line": line,
        "snippet": snippet,
        "package_name": package_name,
        "package_version": package_version,
        "fixed_version": fixed_version,
        "references": references or [],
        "cwe": cwe,
    }


def scan_code(
    code: str,
    filename: str = "snippet.py",
    depth: str = "deep",
    focus: str = "all",
) -> dict[str, Any]:
    max_depth = DEPTH_RANK.get(depth, 2)
    findings: list[dict[str, Any]] = []
    lines = code.splitlines()

    for idx, line_text in enumerate(lines, start=1):
        stripped = line_text.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("//"):
            continue
        for pat in CODE_PATTERNS:
            if DEPTH_RANK[pat.min_depth] > max_depth:
                continue
            if focus in {"breach", "bug"} and pat.focus != focus:
                continue
            if pat.regex.search(line_text):
                triage = "show" if pat.severity in {"critical", "high"} else "review"
                findings.append(
                    _make_finding(
                        fid=pat.id,
                        title=pat.title,
                        severity=pat.severity,
                        category="code-audit",
                        description=pat.description,
                        remediation=pat.remediation,
                        triage=triage,
                        confidence="high" if pat.severity in {"critical", "high"} else "medium",
                        evidence_strength="confirmed" if pat.severity == "critical" else "moderate",
                        file=filename,
                        line=idx,
                        snippet=stripped[:180],
                        cwe=pat.cwe,
                    )
                )

    return {
        "target": filename,
        "lines_scanned": len(lines),
        "findings": findings,
        "components": [],
        "steps": [
            f"Parsed {len(lines)} line(s) from {filename}",
            f"Applied {depth} depth ({focus} focus) static rules",
            f"Identified {len(findings)} potential finding(s)",
        ],
    }


# ---------- Dependency / OSV Scanner ----------


def _parse_package_json(raw: str) -> list[dict[str, str]]:
    data = json.loads(raw)
    pkgs: list[dict[str, str]] = []
    for section, scope in (("dependencies", "direct"), ("devDependencies", "dev")):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            ver = re.sub(r"^[\^~>=<=\s]+", "", str(spec)).split()[0]
            if not ver or ver in {"*", "latest"}:
                ver = ""
            pkgs.append({"name": str(name), "version": ver, "ecosystem": "npm", "scope": scope})
    return pkgs


def _parse_requirements_txt(raw: str) -> list[dict[str, str]]:
    pkgs: list[dict[str, str]] = []
    for line in raw.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]+\])?\s*(?:==|>=|~=)\s*([A-Za-z0-9_.\-+]+)", line)
        if m:
            pkgs.append({"name": m.group(1), "version": m.group(2), "ecosystem": "PyPI", "scope": "direct"})
        else:
            name_only = re.match(r"^([A-Za-z0-9_.\-]+)", line)
            if name_only:
                pkgs.append({"name": name_only.group(1), "version": "", "ecosystem": "PyPI", "scope": "direct"})
    return pkgs


def _osv_severity(vuln: dict[str, Any]) -> str:
    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    if db_sev in {"critical", "high", "medium", "low"}:
        return db_sev
    for sev_entry in vuln.get("severity") or []:
        score_str = str(sev_entry.get("score", ""))
        if "CVSS:3" in score_str:
            # Heuristic fallback if only vector string is present
            if "/C:H/I:H/A:H" in score_str:
                return "critical"
            if "/C:H" in score_str or "/I:H" in score_str:
                return "high"
    return "medium"


def _osv_fixed_version(vuln: dict[str, Any]) -> str | None:
    for aff in vuln.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    return str(ev["fixed"])
    return None


async def scan_dependencies(manifest_text: str, manifest_name: str = "package.json") -> dict[str, Any]:
    steps: list[str] = []
    try:
        if manifest_name.endswith(".json") or manifest_text.lstrip().startswith("{"):
            packages = _parse_package_json(manifest_text)
            manifest_kind = "npm (package.json)"
        else:
            packages = _parse_requirements_txt(manifest_text)
            manifest_kind = "PyPI (requirements.txt)"
    except Exception as exc:
        return {
            "target": manifest_name,
            "findings": [
                _make_finding(
                    fid="manifest-parse-error",
                    title=f"Could not parse {manifest_name}",
                    severity="low",
                    category="supply-chain",
                    description=f"Manifest parsing failed: {exc}",
                    remediation="Ensure valid JSON (package.json) or PEP 508 (requirements.txt) syntax.",
                    triage="review",
                )
            ],
            "components": [],
            "steps": [f"Failed parsing {manifest_name}: {exc}"],
        }

    steps.append(f"Parsed {len(packages)} package(s) from {manifest_kind}")
    if not packages:
        return {"target": manifest_name, "findings": [], "components": [], "steps": steps}

    queries = [
        {
            "package": {"name": p["name"], "ecosystem": p["ecosystem"]},
            **({"version": p["version"]} if p["version"] else {}),
        }
        for p in packages[:100]
    ]

    findings: list[dict[str, Any]] = []
    osv_results: list[dict[str, Any]] = []
    try:
        async with httpx.AsyncClient(timeout=12.0) as client:
            resp = await client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            if resp.status_code == 200:
                osv_results = resp.json().get("results") or []
                steps.append(f"Queried OSV.dev batch API for {len(queries)} package(s)")
            else:
                steps.append(f"OSV.dev returned HTTP {resp.status_code}")
    except Exception as exc:
        steps.append(f"OSV.dev lookup unavailable ({exc}); continuing with manifest analysis")

    for pkg, res in zip(packages, osv_results):
        vulns = res.get("vulns") or []
        if not vulns:
            continue
        # Fetch full metadata for top advisory IDs? Batch already gives id + modified; fetch details for up to 5
        grouped: dict[str, list[dict[str, Any]]] = {}
        for v in vulns[:15]:
            fixed = _osv_fixed_version(v) or "unknown"
            grouped.setdefault(fixed, []).append(v)

        for fixed, group in grouped.items():
            top = group[0]
            vid = str(top.get("id", "OSV-ADVISORY"))
            sev = max((_osv_severity(g) for g in group), key=lambda s: SEVERITY_ORDER.get(s, 1))
            if sev == "medium" and pkg["scope"] == "direct":
                sev = "medium"
            triage = "show" if (sev in {"critical", "high"} or pkg["scope"] == "direct") else "review"
            advisory_ids = [str(g.get("id")) for g in group]
            summary = top.get("summary") or f"{len(group)} advisory(ies) matched in OSV.dev"
            findings.append(
                _make_finding(
                    fid=f"osv-{pkg['name']}-{vid}",
                    title=f"{pkg['name']}@{pkg['version'] or '*'}: {vid}",
                    severity=sev,
                    category="supply-chain",
                    description=f"{summary}. Matched {len(group)} OSV record(s): {', '.join(advisory_ids[:4])}.",
                    remediation=(
                        f"Upgrade {pkg['name']} to {fixed} or later."
                        if fixed != "unknown"
                        else f"Review {pkg['name']} advisories on OSV.dev and apply vendor mitigation."
                    ),
                    triage=triage,
                    confidence="high" if pkg["version"] else "medium",
                    evidence_strength="confirmed" if pkg["version"] else "moderate",
                    file=manifest_name,
                    package_name=pkg["name"],
                    package_version=pkg["version"] or "unspecified",
                    fixed_version=None if fixed == "unknown" else fixed,
                    references=[f"https://osv.dev/vulnerability/{aid}" for aid in advisory_ids[:3]],
                )
            )

    steps.append(f"Generated {len(findings)} supply-chain finding(s)")
    return {
        "target": manifest_name,
        "findings": findings,
        "components": packages,
        "steps": steps,
    }


# ---------- Live URL Blackbox + Smoke Probe ----------


def _validate_public_url(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("URL must start with http:// or https:// and include a valid hostname.")

    host = parsed.hostname
    if host.lower() in {"localhost", "127.0.0.1", "::1"} or host.lower().endswith(".local"):
        raise ValueError("Refusing local/loopback hostnames for external probe. Use the built-in Sandbox target instead.")

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc

    for info in infos:
        ip_str = info[4][0]
        ip_obj = ipaddress.ip_address(ip_str.split("%")[0])
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Refusing non-public IP address {ip_obj} (SSRF protection).")

    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"


async def scan_url(target_url: str, asgi_app: Any = None) -> dict[str, Any]:
    is_sandbox = target_url.strip().lower() in {"sandbox", "internal://sandbox", "/t", "/t/"}
    findings: list[dict[str, Any]] = []
    steps: list[str] = []

    if is_sandbox:
        if asgi_app is None:
            raise ValueError("Internal sandbox app unavailable.")
        base = "http://internal.local/t"
        client_kwargs: dict[str, Any] = {
            "transport": httpx.ASGITransport(app=asgi_app),
            "base_url": "http://internal.local",
            "timeout": 6.0,
        }
        prefix = "/t"
        display_target = "RedLoop Internal Sandbox (/t)"
        steps.append("Probing internal vulnerable Flask target (/t) via ASGI transport")
    else:
        base = _validate_public_url(target_url)
        client_kwargs = {"timeout": 6.0, "follow_redirects": False}
        prefix = ""
        display_target = base
        steps.append(f"Validated public target {base} (SSRF checks passed)")

    async with httpx.AsyncClient(**client_kwargs) as client:
        root_url = f"{prefix}/" if is_sandbox else base
        try:
            res = await client.get(root_url)
        except Exception as exc:
            findings.append(
                _make_finding(
                    fid="smoke-unreachable",
                    title="Target is unreachable",
                    severity="critical",
                    category="smoke",
                    description=f"Request to {display_target} failed: {exc}",
                    remediation="Verify the target URL is reachable and listening.",
                    triage="show",
                )
            )
            return {"target": display_target, "findings": findings, "components": [], "steps": steps}

        steps.append(f"Root probe returned HTTP {res.status_code}")
        headers = {k.lower(): v for k, v in res.headers.items()}

        required_headers = [
            ("strict-transport-security", "medium", "Missing HSTS header — browsers may downgrade to HTTP.", "Add Strict-Transport-Security: max-age=63072000; includeSubDomains"),
            ("content-security-policy", "medium", "Missing Content-Security-Policy — weaker defense against XSS.", "Define a strict Content-Security-Policy header."),
            ("x-frame-options", "low", "Missing X-Frame-Options — page may be framed (clickjacking risk).", "Add X-Frame-Options: DENY or CSP frame-ancestors 'none'."),
            ("x-content-type-options", "low", "Missing X-Content-Type-Options: nosniff header.", "Add X-Content-Type-Options: nosniff."),
        ]
        for h_name, sev, desc, rem in required_headers:
            if h_name not in headers:
                findings.append(
                    _make_finding(
                        fid=f"header-missing-{h_name}",
                        title=f"Missing security header: {h_name}",
                        severity=sev,
                        category="blackbox",
                        description=desc,
                        remediation=rem,
                        triage="review" if sev == "medium" else "hide",
                        confidence="high",
                        evidence_strength="weak",
                        file=display_target,
                    )
                )

        # CORS check
        try:
            cors_res = await client.get(root_url, headers={"Origin": "https://evil.example.com"})
            acao = cors_res.headers.get("access-control-allow-origin", "")
            acac = cors_res.headers.get("access-control-allow-credentials", "").lower()
            if acao == "https://evil.example.com" and acac == "true":
                findings.append(
                    _make_finding(
                        fid="cors-origin-reflection",
                        title="CORS reflects arbitrary Origin with credentials",
                        severity="critical",
                        category="blackbox",
                        description="Server reflects untrusted Origin with Allow-Credentials: true.",
                        remediation="Use an explicit trusted origin allowlist.",
                        triage="show",
                        file=display_target,
                    )
                )
            elif acao == "*":
                findings.append(
                    _make_finding(
                        fid="cors-wildcard",
                        title="CORS Access-Control-Allow-Origin is '*'",
                        severity="medium",
                        category="blackbox",
                        description="Server returns wildcard Access-Control-Allow-Origin: *.",
                        remediation="Restrict CORS origins if endpoints serve sensitive data.",
                        triage="review",
                        file=display_target,
                    )
                )
        except Exception:
            pass

        # Exposed path & sandbox vulnerability probes
        probe_paths = [
            ("/.env", "Exposed .env file", "critical"),
            ("/.git/config", "Exposed .git/config", "high"),
            ("/openapi.json", "Public OpenAPI specification", "info"),
            ("/robots.txt", "Public robots.txt", "info"),
        ]
        if is_sandbox:
            probe_paths.extend(
                [
                    ("/files?name=../secrets.txt", "Path traversal exposes secrets.txt", "critical"),
                    ("/files?name=readme.txt", "Public file reader endpoint", "info"),
                ]
            )

        for p, label, sev in probe_paths:
            try:
                p_url = f"{prefix}{p}" if is_sandbox else f"{base}{p}"
                pr = await client.get(p_url)
                if pr.status_code == 200 and len(pr.text) > 0:
                    if p == "/.env" and "=" not in pr.text:
                        continue
                    if p == "/.git/config" and "[core]" not in pr.text:
                        continue
                    is_critical = sev in {"critical", "high"}
                    findings.append(
                        _make_finding(
                            fid=f"exposed-{re.sub(r'[^a-z0-9]+', '-', p).strip('-')}",
                            title=f"{label} ({p})",
                            severity=sev,
                            category="blackbox" if not is_sandbox or "secrets" not in p else "exploit-probe",
                            description=f"GET {p} returned HTTP 200 ({len(pr.text)} bytes).",
                            remediation="Restrict access, sanitize file paths, and remove sensitive artifacts from web roots.",
                            triage="show" if is_critical else "hide",
                            confidence="high" if is_critical else "low",
                            evidence_strength="confirmed" if is_critical else "weak",
                            file=p,
                            snippet=pr.text[:140].replace("\n", " "),
                        )
                    )
            except Exception:
                continue

        # Smoke error leakage probe
        try:
            err_url = f"{prefix}/login" if is_sandbox else f"{base}/%00"
            if is_sandbox:
                er = await client.post(err_url, data={"username": "admin'", "password": "x"})
            else:
                er = await client.get(err_url)
            if er.status_code >= 500 or any(tok in er.text for tok in ("SQL error:", "Traceback", "SyntaxError", "TypeError")):
                findings.append(
                    _make_finding(
                        fid="smoke-error-leak",
                        title="Unhandled error / SQL detail leaked in response",
                        severity="high" if "SQL error" in er.text else "medium",
                        category="smoke",
                        description="Malformed input triggered a 500 or exposed internal exception/SQL details.",
                        remediation="Catch exceptions globally and return generic error messages.",
                        triage="show",
                        file=err_url,
                        snippet=er.text[:160].replace("\n", " "),
                    )
                )
        except Exception:
            pass

    steps.append(f"Completed blackbox + smoke probe ({len(findings)} finding(s))")
    return {"target": display_target, "findings": findings, "components": [], "steps": steps}


# ---------- GitHub Repo Posture Audit ----------


def _parse_github_slug(raw: str) -> str:
    cleaned = raw.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if "github.com/" in cleaned:
        cleaned = cleaned.split("github.com/", 1)[1]
    parts = [p for p in cleaned.split("/") if p]
    if len(parts) < 2:
        raise ValueError("Provide a GitHub repo as 'owner/repo' or 'https://github.com/owner/repo'.")
    return f"{parts[0]}/{parts[1]}"


async def scan_github(repo_input: str) -> dict[str, Any]:
    slug = _parse_github_slug(repo_input)
    steps: list[str] = [f"Auditing GitHub repository {slug}"]
    findings: list[dict[str, Any]] = []
    api_headers = {"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-Shield/1.0"}

    async with httpx.AsyncClient(timeout=10.0, headers=api_headers) as client:
        repo_res = await client.get(f"https://api.github.com/repos/{slug}")
        if repo_res.status_code == 404:
            raise ValueError(
                f"Repository '{slug}' is private or not found. Enter a public GitHub repo (e.g. 'pallets/flask')."
            )
        if repo_res.status_code == 403:
            raise ValueError("GitHub API rate limit reached for unauthenticated requests. Try again shortly.")
        if repo_res.status_code != 200:
            raise ValueError(f"GitHub API returned HTTP {repo_res.status_code}.")

        repo = repo_res.json()
        default_branch = repo.get("default_branch", "main")
        steps.append(f"Loaded metadata (visibility={repo.get('visibility', 'public')}, default_branch={default_branch})")

        if repo.get("archived"):
            findings.append(
                _make_finding(
                    fid="gh-archived-repo",
                    title="Repository is archived",
                    severity="info",
                    category="github-posture",
                    description="Archived repositories do not receive dependency or security updates.",
                    remediation="Verify this repository is no longer deployed in production.",
                    triage="review",
                    file=slug,
                )
            )

        sec = repo.get("security_and_analysis") or {}
        if sec:
            ss = (sec.get("secret_scanning") or {}).get("status")
            if ss and ss != "enabled":
                findings.append(
                    _make_finding(
                        fid="gh-secret-scanning-off",
                        title="GitHub secret scanning is not enabled",
                        severity="medium",
                        category="github-posture",
                        description="Secret scanning helps catch leaked tokens and credentials before abuse.",
                        remediation="Enable secret scanning & push protection in Repository Settings → Code security.",
                        triage="show",
                        file=slug,
                    )
                )

        # Check workflows
        wf_res = await client.get(f"https://api.github.com/repos/{slug}/contents/.github/workflows")
        if wf_res.status_code == 200 and isinstance(wf_res.json(), list):
            workflows = [w for w in wf_res.json() if isinstance(w, dict) and w.get("name", "").endswith((".yml", ".yaml"))]
            steps.append(f"Inspecting {len(workflows)} GitHub Actions workflow(s)")
            for wf in workflows[:6]:
                wf_path = wf.get("path", wf.get("name", "workflow.yml"))
                file_res = await client.get(f"https://api.github.com/repos/{slug}/contents/{wf_path}")
                if file_res.status_code != 200:
                    continue
                content_b64 = file_res.json().get("content", "")
                try:
                    wf_text = base64.b64decode(content_b64).decode("utf-8", errors="replace")
                except Exception:
                    continue

                if "pull_request_target" in wf_text:
                    findings.append(
                        _make_finding(
                            fid=f"gh-prt-{wf.get('name')}",
                            title=f"pull_request_target trigger in {wf_path}",
                            severity="high",
                            category="github-posture",
                            description="pull_request_target runs with write tokens and secrets; checking out PR head code risks pwn-request.",
                            remediation="Avoid checking out untrusted PR head refs under pull_request_target.",
                            triage="show",
                            file=wf_path,
                            cwe="CWE-284",
                        )
                    )
                if re.search(r"uses:\s*[^@\s]+@(main|master)\b", wf_text):
                    findings.append(
                        _make_finding(
                            fid=f"gh-unpinned-action-{wf.get('name')}",
                            title=f"Unpinned GitHub Action (@main/@master) in {wf_path}",
                            severity="medium",
                            category="github-posture",
                            description="Mutable branch refs allow upstream action compromises to run in CI.",
                            remediation="Pin third-party actions to full 40-character commit SHAs.",
                            triage="review",
                            file=wf_path,
                        )
                    )
                if re.search(r"curl\s+[^|\n]+\|\s*(ba)?sh", wf_text):
                    findings.append(
                        _make_finding(
                            fid=f"gh-curl-pipe-{wf.get('name')}",
                            title=f"Unverified curl-pipe-shell in {wf_path}",
                            severity="high",
                            category="github-posture",
                            description="Piping remote scripts straight to shell bypasses integrity verification.",
                            remediation="Download artifacts with pinned checksums before execution.",
                            triage="show",
                            file=wf_path,
                        )
                    )
        else:
            steps.append("No .github/workflows directory found")
            findings.append(
                _make_finding(
                    fid="gh-no-ci-workflows",
                    title="No GitHub Actions CI security workflows detected",
                    severity="low",
                    category="github-posture",
                    description="No workflows found under .github/workflows for automated CI gates.",
                    remediation="Add CI security scanning (SARIF upload / dependency review) in .github/workflows/.",
                    triage="review",
                    file=slug,
                )
            )

        # Open PR count
        prs_res = await client.get(f"https://api.github.com/repos/{slug}/pulls?state=open&per_page=5")
        if prs_res.status_code == 200 and isinstance(prs_res.json(), list):
            steps.append(f"Checked open pull requests ({len(prs_res.json())} returned)")

    return {"target": slug, "findings": findings, "components": [], "steps": steps}


# ---------- Policy Gate, Risk Score & Release Evidence ----------


def compute_risk_score(findings: list[dict[str, Any]]) -> int:
    weights = {"critical": 28, "high": 16, "medium": 7, "low": 2, "info": 0}
    raw = sum(weights.get(f.get("severity", "info"), 0) for f in findings)
    return min(100, raw)


def evaluate_policy(
    findings: list[dict[str, Any]],
    fail_on: str = "high",
    max_critical: int = 0,
    max_high: int = 2,
) -> dict[str, Any]:
    counts = {sev: 0 for sev in ("critical", "high", "medium", "low", "info")}
    for f in findings:
        sev = f.get("severity", "info")
        if sev in counts:
            counts[sev] += 1

    reasons: list[str] = []
    threshold = SEVERITY_ORDER.get(fail_on, 99) if fail_on != "none" else 99
    for f in findings:
        if SEVERITY_ORDER.get(f.get("severity", "info"), 0) >= threshold:
            reasons.append(f"Finding '{f['title']}' meets fail_on='{fail_on}' ({f['severity']})")
            break

    if counts["critical"] > max_critical:
        reasons.append(f"Critical findings ({counts['critical']}) exceed max_critical ({max_critical})")
    if counts["high"] > max_high:
        reasons.append(f"High findings ({counts['high']}) exceed max_high ({max_high})")

    return {
        "status": "FAIL" if reasons else "PASS",
        "fail_on": fail_on,
        "counts": counts,
        "reasons": reasons,
        "risk_score": compute_risk_score(findings),
    }


def build_sarif(target: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    rules_map: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        fid = f["id"]
        if fid not in rules_map:
            rules_map[fid] = {
                "id": fid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"]},
                "help": {"text": f["remediation"]},
                "properties": {
                    "category": f["category"],
                    "security-severity": SARIF_SEVERITY.get(f["severity"], "0.0"),
                    "tags": ["security", f["category"], f["severity"]],
                },
            }
        level = "error" if f["severity"] in {"critical", "high"} else "warning" if f["severity"] == "medium" else "note"
        loc: dict[str, Any] = {"physicalLocation": {"artifactLocation": {"uri": f.get("file") or target}}}
        if f.get("line"):
            loc["physicalLocation"]["region"] = {"startLine": f["line"]}
        results.append(
            {
                "ruleId": fid,
                "level": level,
                "message": {"text": f["description"]},
                "fingerprints": {"redloop/v1": f["fingerprint"]},
                "locations": [loc],
            }
        )

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "RedLoop Red-Shield",
                        "informationUri": "https://github.com/DHANANJAY-2006/RedLoop",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def build_cyclonedx(target: str, components: list[dict[str, str]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    bom_components = [
        {
            "type": "library",
            "name": c["name"],
            "version": c.get("version") or "unknown",
            "purl": f"pkg:{c.get('ecosystem', 'generic').lower()}/{c['name']}"
            + (f"@{c['version']}" if c.get("version") else ""),
        }
        for c in components
    ]
    vulns = [
        {
            "id": f["id"],
            "description": f["description"],
            "ratings": [{"severity": f["severity"]}],
            "recommendation": f["remediation"],
        }
        for f in findings
        if f.get("category") == "supply-chain"
    ]
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": [{"name": "RedLoop Red-Shield", "version": "0.1.0"}],
            "component": {"type": "application", "name": target},
        },
        "components": bom_components,
        "vulnerabilities": vulns,
    }


def build_openvex(target: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    statements = []
    for f in findings:
        statements.append(
            {
                "vulnerability": {"name": f["id"]},
                "products": [{"@id": target}],
                "status": "not_affected" if f.get("triage") == "hide" else "affected" if f["severity"] in {"critical", "high"} else "under_investigation",
                "impact_statement": f["description"],
                "timestamp": now,
            }
        )
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:redloop:vex:{_fingerprint([target, now])}",
        "author": "RedLoop Red-Shield",
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }


def build_fix_brief(target: str, policy: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    lines = [
        f"# Red-Shield Fix Brief — `{target}`",
        "",
        f"- **Policy Gate:** {policy['status']} (`fail_on={policy['fail_on']}`)",
        f"- **Risk Score:** {policy['risk_score']} / 100",
        f"- **Total Findings:** {len(findings)}",
        "",
        "## Actionable Findings",
        "",
    ]
    if not findings:
        lines.append("No security findings reported.")
        return "\n".join(lines)

    for i, f in enumerate(findings, start=1):
        loc = f" (`{f['file']}:{f['line']}`)" if f.get("file") and f.get("line") else f" (`{f['file']}`)" if f.get("file") else ""
        lines.extend(
            [
                f"### {i}. [{f['severity'].upper()}] {f['title']}{loc}",
                f"- **Triage:** `{f['triage']}` · **Category:** `{f['category']}`" + (f" · **CWE:** `{f['cwe']}`" if f.get("cwe") else ""),
                f"- **Detail:** {f['description']}",
                f"- **Fix:** {f['remediation']}",
                "",
            ]
        )
    return "\n".join(lines)
