"""Red-Shield real-data security scanner & release evidence engine.

Provides:
- Multi-file static Code Audit (SAST + multi-provider secret detection)
- Real Dependency & CVE Audit via OSV.dev batch + full advisory details + npm/PyPI registry metadata
- SSRF-guarded Live Public URL Probe (real TLS certificate check, HTTP headers, cookies, CORS, exposed paths)
- GitHub Repository Posture & CI Audit (metadata, workflows, root manifest CVE scan, optional token)
- Policy Gate evaluation, baseline diffing, and SARIF 2.1.0 / CycloneDX 1.5 / OpenVEX / Fix Brief exports
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import re
import socket
import ssl
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import httpx

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SARIF_SEVERITY = {"critical": "9.5", "high": "8.0", "medium": "5.0", "low": "2.0", "info": "0.0"}
DEPTH_RANK = {"basic": 0, "major": 1, "deep": 2}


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
        title="Hardcoded secret, password, or API key",
        severity="critical",
        focus="breach",
        min_depth="basic",
        regex=re.compile(r"""(api[_-]?key|secret|password|passwd|token|credential|auth[_-]?token)\s*[:=]\s*["'][A-Za-z0-9+/=_\-]{12,}["']""", re.I),
        description="A credential or API secret appears hardcoded in source code.",
        remediation="Move secrets to environment variables or a secret manager and rotate exposed credentials.",
        cwe="CWE-798",
    ),
    CodePattern(
        id="aws-key",
        title="AWS IAM access key ID hardcoded",
        severity="critical",
        focus="breach",
        min_depth="basic",
        regex=re.compile(r"AKIA[0-9A-Z]{16}"),
        description="An AWS IAM access key ID is embedded in source code.",
        remediation="Revoke and rotate the IAM key immediately; use short-lived IAM roles.",
        cwe="CWE-798",
    ),
    CodePattern(
        id="provider-token",
        title="Cloud / AI / GitHub provider token embedded",
        severity="critical",
        focus="breach",
        min_depth="basic",
        regex=re.compile(r"\b(ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|sk-[A-Za-z0-9\-_]{24,}|xox[baprs]-[A-Za-z0-9\-]{16,}|AIza[0-9A-Za-z\-_]{35})\b"),
        description="A provider API token (GitHub, OpenAI/Anthropic, Slack, or Google) appears directly in code.",
        remediation="Revoke the exposed token immediately and load it via runtime environment secrets.",
        cwe="CWE-798",
    ),
    CodePattern(
        id="private-key-pem",
        title="Private key material in source",
        severity="critical",
        focus="breach",
        min_depth="basic",
        regex=re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        description="A PEM-encoded private key is committed inside source code.",
        remediation="Remove the private key, rotate certificates, and inject keys via runtime secrets.",
        cwe="CWE-321",
    ),
    CodePattern(
        id="sql-fstring-or-concat",
        title="SQL query built via string interpolation or concatenation",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"""(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE).*(\{|\+|%\s*[a-zA-Z_(]|req\.|params\.|query\.|body\.|username|password)""", re.I),
        description="SQL statement appears dynamically constructed from variables or request data.",
        remediation="Use parameterized queries or bound ORM parameters instead of string interpolation.",
        cwe="CWE-89",
    ),
    CodePattern(
        id="eval-usage",
        title="Dynamic code execution via eval() / new Function()",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"\b(eval\s*\(|new\s+Function\s*\()"),
        description="eval() or new Function() executes arbitrary expressions and enables RCE if untrusted input reaches it.",
        remediation="Replace dynamic evaluation with JSON.parse, ast.literal_eval, or explicit dispatch maps.",
        cwe="CWE-95",
    ),
    CodePattern(
        id="exec-shell",
        title="Shell command execution with shell=True or interpolated input",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"(subprocess\.(call|run|Popen|check_output)\s*\([^)]*shell\s*=\s*True|\bos\.(system|popen)\s*\(|\b(exec|execSync|spawnSync)\s*\([^)]*(\$|\+))"),
        description="OS command execution invokes a shell or concatenated strings, risking command injection.",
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
        title="Unvalidated file path join or read",
        severity="high",
        focus="bug",
        min_depth="basic",
        regex=re.compile(r"(os\.path\.join|readFile|readFileSync|createReadStream|open)\s*\([^)]*(name|file|path|req\.|params\.|query\.|args)"),
        description="Filesystem access appears to join user-controlled paths without canonicalization.",
        remediation="Resolve the canonical path and verify it resides inside the allowed base directory.",
        cwe="CWE-22",
    ),
    CodePattern(
        id="ssrf-unvalidated-fetch",
        title="Outbound request with unvalidated URL input",
        severity="high",
        focus="bug",
        min_depth="major",
        regex=re.compile(r"\b(fetch|axios\.(get|post|request)|httpx\.\w+|requests\.(get|post|request))\s*\(\s*(req\.|request\.|url|target|endpoint)", re.I),
        description="Outbound HTTP client call may accept user-supplied URLs without SSRF allowlist checks.",
        remediation="Validate URL schemes (http/https) and block private, loopback, and metadata IP ranges.",
        cwe="CWE-918",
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
        remediation="Keep TLS certificate verification enabled and configure valid CA bundles.",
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
        remediation="Reject __proto__/constructor keys and use Object.create(null) or Map.",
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
        remediation="Render text safely via framework escaping or sanitize HTML with DOMPurify.",
        cwe="CWE-79",
    ),
    CodePattern(
        id="jwt-weak-verify",
        title="JWT decoded without signature verification or alg=none",
        severity="high",
        focus="bug",
        min_depth="major",
        regex=re.compile(r"""(jwt\.decode\s*\([^)]*verify\s*=\s*False|algorithms\s*=\s*\[[^\]]*none)""", re.I),
        description="Skipping JWT signature verification allows forged authentication tokens.",
        remediation="Verify JWT signatures against an explicit algorithm allowlist (e.g., HS256/RS256).",
        cwe="CWE-347",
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


def _fingerprint(parts: list[str]) -> str:
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:16]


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
    code: str = "",
    filename: str = "source.py",
    depth: str = "deep",
    focus: str = "all",
    files: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    targets = files if files else [{"filename": filename, "content": code}]
    max_depth = DEPTH_RANK.get(depth, 2)
    findings: list[dict[str, Any]] = []
    total_lines = 0

    for item in targets:
        fname = item.get("filename") or "source.txt"
        body = item.get("content") or ""
        lines = body.splitlines()
        total_lines += len(lines)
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
                            file=fname,
                            line=idx,
                            snippet=stripped[:180],
                            cwe=pat.cwe,
                        )
                    )

    label = targets[0]["filename"] if len(targets) == 1 else f"{len(targets)} uploaded files"
    return {
        "target": label,
        "lines_scanned": total_lines,
        "findings": findings,
        "components": [],
        "steps": [
            f"Scanned {total_lines} line(s) across {len(targets)} file(s)",
            f"Applied {len(CODE_PATTERNS)} SAST rules (depth={depth}, focus={focus})",
            f"Identified {len(findings)} finding(s)",
        ],
    }


# ---------- Real Dependency / OSV Scanner ----------


def _parse_package_json(raw: str) -> list[dict[str, str]]:
    data = json.loads(raw)
    pkgs: list[dict[str, str]] = []
    for section, scope in (("dependencies", "direct"), ("devDependencies", "dev")):
        deps = data.get(section) or {}
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            ver = re.sub(r"^[\^~>=<=\s]+", "", str(spec)).split()[0]
            if not ver or ver in {"*", "latest"} or ver.startswith(("workspace:", "file:", "git+")):
                ver = ""
            pkgs.append({"name": str(name), "version": ver, "ecosystem": "npm", "scope": scope})
    return pkgs


def _parse_package_lock(raw: str) -> list[dict[str, str]]:
    data = json.loads(raw)
    pkgs: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    packages_obj = data.get("packages") or {}
    if isinstance(packages_obj, dict) and packages_obj:
        for path_key, meta in packages_obj.items():
            if not path_key or not isinstance(meta, dict):
                continue
            name = meta.get("name") or path_key.split("node_modules/")[-1]
            ver = str(meta.get("version") or "")
            if name and (name, ver) not in seen:
                seen.add((name, ver))
                pkgs.append({"name": name, "version": ver, "ecosystem": "npm", "scope": "direct" if path_key.count("node_modules/") == 1 else "transitive"})
    elif isinstance(data.get("dependencies"), dict):
        for name, meta in data["dependencies"].items():
            ver = str(meta.get("version") or "") if isinstance(meta, dict) else ""
            pkgs.append({"name": name, "version": ver, "ecosystem": "npm", "scope": "direct"})
    return pkgs[:250]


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


def _parse_go_mod(raw: str) -> list[dict[str, str]]:
    pkgs: list[dict[str, str]] = []
    for line in raw.splitlines():
        s = line.strip()
        m = re.match(r"^([^\s/]+(?:/[^\s]+)+)\s+(v[0-9]+\.[0-9]+\.[0-9][^\s]*)", s)
        if m:
            pkgs.append({"name": m.group(1), "version": m.group(2), "ecosystem": "Go", "scope": "direct"})
    return pkgs


def _parse_cargo_toml(raw: str) -> list[dict[str, str]]:
    pkgs: list[dict[str, str]] = []
    in_deps = False
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith("["):
            in_deps = "dependencies" in s.lower()
            continue
        if in_deps and "=" in s and not s.startswith("#"):
            k, v = s.split("=", 1)
            vm = re.search(r'"([0-9]+\.[0-9]+[^"]*)"', v)
            pkgs.append({"name": k.strip(), "version": vm.group(1) if vm else "", "ecosystem": "crates.io", "scope": "direct"})
    return pkgs


def _osv_severity(vuln: dict[str, Any]) -> str:
    db_sev = str((vuln.get("database_specific") or {}).get("severity", "")).lower()
    if db_sev in {"critical", "high", "medium", "low"}:
        return db_sev
    for sev_entry in vuln.get("severity") or []:
        score_str = str(sev_entry.get("score", ""))
        if "CVSS:3" in score_str:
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


async def _fetch_osv_details(client: httpx.AsyncClient, vuln_ids: list[str]) -> dict[str, dict[str, Any]]:
    unique_ids = list(dict.fromkeys(vuln_ids))[:20]
    if not unique_ids:
        return {}

    async def _one(vid: str) -> tuple[str, dict[str, Any] | None]:
        try:
            r = await client.get(f"https://api.osv.dev/v1/vulns/{vid}", timeout=8.0)
            if r.status_code == 200:
                return vid, r.json()
        except Exception:
            pass
        return vid, None

    pairs = await asyncio.gather(*[_one(v) for v in unique_ids])
    return {vid: data for vid, data in pairs if data is not None}


async def scan_dependencies(manifest_text: str, manifest_name: str = "package.json") -> dict[str, Any]:
    steps: list[str] = []
    fname = manifest_name.lower()
    try:
        if fname.endswith("package-lock.json"):
            packages = _parse_package_lock(manifest_text)
            manifest_kind = "npm lockfile (package-lock.json)"
        elif fname.endswith(".json") or manifest_text.lstrip().startswith("{"):
            packages = _parse_package_json(manifest_text)
            manifest_kind = "npm (package.json)"
        elif fname.endswith("go.mod") or "module " in manifest_text and "require" in manifest_text:
            packages = _parse_go_mod(manifest_text)
            manifest_kind = "Go (go.mod)"
        elif fname.endswith("cargo.toml"):
            packages = _parse_cargo_toml(manifest_text)
            manifest_kind = "Rust (Cargo.toml)"
        else:
            packages = _parse_requirements_txt(manifest_text)
            manifest_kind = "PyPI (requirements.txt)"
    except Exception as exc:
        raise ValueError(f"Could not parse {manifest_name}: {exc}") from exc

    steps.append(f"Parsed {len(packages)} package(s) from {manifest_kind}")
    if not packages:
        return {"target": manifest_name, "findings": [], "components": [], "steps": steps}

    queries = [
        {
            "package": {"name": p["name"], "ecosystem": p["ecosystem"]},
            **({"version": p["version"]} if p["version"] else {}),
        }
        for p in packages[:150]
    ]

    findings: list[dict[str, Any]] = []
    osv_results: list[dict[str, Any]] = []
    details_map: dict[str, dict[str, Any]] = {}

    async with httpx.AsyncClient(timeout=15.0) as client:
        resp = await client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
        if resp.status_code != 200:
            raise ValueError(f"OSV.dev API returned HTTP {resp.status_code}")
        osv_results = resp.json().get("results") or []
        steps.append(f"Queried live OSV.dev batch API for {len(queries)} package(s)")

        # Fetch full official advisory metadata (summary, aliases/CVE, severity, fixed versions)
        top_ids: list[str] = []
        for res in osv_results:
            for v in (res.get("vulns") or [])[:3]:
                if v.get("id"):
                    top_ids.append(str(v["id"]))
        details_map = await _fetch_osv_details(client, top_ids)
        if details_map:
            steps.append(f"Enriched {len(details_map)} advisory(ies) with full OSV CVE metadata")

    for pkg, res in zip(packages, osv_results):
        raw_vulns = res.get("vulns") or []
        if not raw_vulns:
            continue
        enriched_vulns = [details_map.get(str(v.get("id")), v) for v in raw_vulns[:15]]

        grouped: dict[str, list[dict[str, Any]]] = {}
        for v in enriched_vulns:
            fixed = _osv_fixed_version(v) or "unfixed"
            grouped.setdefault(fixed, []).append(v)

        for fixed, group in grouped.items():
            top = max(group, key=lambda g: SEVERITY_ORDER.get(_osv_severity(g), 1))
            vid = str(top.get("id", "OSV-ADVISORY"))
            aliases = [a for g in group for a in (g.get("aliases") or []) if str(a).startswith("CVE-")]
            cve_label = aliases[0] if aliases else vid
            sev = _osv_severity(top)
            triage = "show" if (sev in {"critical", "high"} or pkg["scope"] == "direct") else "review"
            advisory_ids = [str(g.get("id")) for g in group]
            summary = top.get("summary") or (top.get("details") or "")[:180] or f"Matched {len(group)} OSV advisory(ies)"
            findings.append(
                _make_finding(
                    fid=f"osv-{pkg['name']}-{cve_label}",
                    title=f"{pkg['name']}@{pkg['version'] or '*'}: {cve_label}",
                    severity=sev,
                    category="supply-chain",
                    description=f"{summary}. Advisories: {', '.join(advisory_ids[:4])}" + (f" (Aliases: {', '.join(list(dict.fromkeys(aliases))[:3])})" if aliases else ""),
                    remediation=(
                        f"Upgrade {pkg['name']} to {fixed} or later."
                        if fixed != "unfixed"
                        else f"No fixed version listed in OSV yet; review {', '.join(advisory_ids[:2])} for workarounds."
                    ),
                    triage=triage,
                    confidence="high" if pkg["version"] else "medium",
                    evidence_strength="confirmed" if pkg["version"] else "moderate",
                    file=manifest_name,
                    package_name=pkg["name"],
                    package_version=pkg["version"] or "unspecified",
                    fixed_version=None if fixed == "unfixed" else fixed,
                    references=[f"https://osv.dev/vulnerability/{aid}" for aid in advisory_ids[:3]],
                )
            )

    steps.append(f"Generated {len(findings)} grouped supply-chain finding(s)")
    return {
        "target": manifest_name,
        "findings": findings,
        "components": packages,
        "steps": steps,
    }


# ---------- Real Live URL Probe (TLS + Headers + Cookies + CORS + Paths) ----------


def validate_public_url(raw_url: str) -> str:
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("Enter a valid public URL starting with http:// or https://.")

    host = parsed.hostname
    if host.lower() in {"localhost", "127.0.0.1", "::1"} or host.lower().endswith(".local"):
        raise ValueError("Localhost and internal hostnames are blocked (SSRF protection).")

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve hostname '{host}': {exc}") from exc

    for info in infos:
        ip_obj = ipaddress.ip_address(info[4][0].split("%")[0])
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise ValueError(f"Non-public IP address {ip_obj} blocked (SSRF protection).")

    return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"


def _inspect_tls(hostname: str, port: int = 443) -> dict[str, Any] | None:
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=5.0) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert() or {}
                not_after = cert.get("notAfter")
                days_left: int | None = None
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                issuer_parts = dict(x[0] for x in cert.get("issuer", ()) if x)
                return {
                    "version": ssock.version(),
                    "issuer": issuer_parts.get("organizationName") or issuer_parts.get("commonName") or "Unknown CA",
                    "days_left": days_left,
                }
    except ssl.SSLError as exc:
        return {"error": f"TLS handshake/certificate validation failed: {exc}"}
    except Exception:
        return None


async def scan_url(target_url: str) -> dict[str, Any]:
    base = validate_public_url(target_url)
    parsed = urlparse(base)
    findings: list[dict[str, Any]] = []
    steps: list[str] = [f"Validated public URL {base} (SSRF checks passed)"]

    if parsed.scheme == "http":
        findings.append(
            _make_finding(
                fid="transport-cleartext-http",
                title="Target uses unencrypted HTTP instead of HTTPS",
                severity="high",
                category="transport",
                description="Traffic over plain HTTP can be intercepted or tampered with on the network.",
                remediation="Enforce HTTPS with TLS 1.2+ and redirect all HTTP traffic to HTTPS.",
                triage="show",
                file=base,
                cwe="CWE-319",
            )
        )
    else:
        tls_info = await asyncio.to_thread(_inspect_tls, parsed.hostname or "", parsed.port or 443)
        if tls_info:
            if "error" in tls_info:
                findings.append(
                    _make_finding(
                        fid="tls-validation-error",
                        title="TLS certificate verification error",
                        severity="critical",
                        category="transport",
                        description=str(tls_info["error"]),
                        remediation="Install a valid, unexpired certificate trusted by standard root CAs.",
                        triage="show",
                        file=base,
                        cwe="CWE-295",
                    )
                )
            else:
                days = tls_info.get("days_left")
                steps.append(f"TLS {tls_info.get('version')} verified (issuer: {tls_info.get('issuer')}, expires in {days}d)")
                if isinstance(days, int) and days < 14:
                    findings.append(
                        _make_finding(
                            fid="tls-expiring-soon",
                            title=f"TLS certificate expires in {days} day(s)",
                            severity="high" if days <= 3 else "medium",
                            category="transport",
                            description=f"Certificate issued by {tls_info.get('issuer')} expires in {days} day(s).",
                            remediation="Renew the TLS certificate immediately and verify auto-renewal.",
                            triage="show",
                            file=base,
                        )
                    )

    async with httpx.AsyncClient(timeout=8.0, follow_redirects=True) as client:
        res = await client.get(base)
        steps.append(f"GET {base} -> HTTP {res.status_code} ({round(res.elapsed.total_seconds() * 1000)}ms)")
        headers = {k.lower(): v for k, v in res.headers.items()}

        required_headers = [
            ("strict-transport-security", "medium", "Missing HSTS header — browsers may allow HTTP downgrade.", "Add Strict-Transport-Security: max-age=63072000; includeSubDomains"),
            ("content-security-policy", "medium", "Missing Content-Security-Policy header.", "Define a strict Content-Security-Policy."),
            ("x-frame-options", "low", "Missing X-Frame-Options header (clickjacking hardening).", "Add X-Frame-Options: DENY or CSP frame-ancestors."),
            ("x-content-type-options", "low", "Missing X-Content-Type-Options: nosniff header.", "Add X-Content-Type-Options: nosniff."),
            ("referrer-policy", "info", "Missing Referrer-Policy header.", "Add Referrer-Policy: strict-origin-when-cross-origin."),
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
                        file=str(res.url),
                    )
                )

        # Cookie security flags
        for raw_cookie in res.headers.get_list("set-cookie"):
            low_c = raw_cookie.lower()
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            missing_flags = [f for f in ("httponly", "secure", "samesite") if f not in low_c]
            if missing_flags:
                findings.append(
                    _make_finding(
                        fid=f"cookie-flags-{cookie_name}",
                        title=f"Cookie '{cookie_name}' missing flags: {', '.join(missing_flags)}",
                        severity="medium" if "httponly" in missing_flags or "secure" in missing_flags else "low",
                        category="blackbox",
                        description=f"Set-Cookie for '{cookie_name}' lacks {', '.join(missing_flags)}.",
                        remediation="Set HttpOnly, Secure, and SameSite=Lax/Strict on sensitive cookies.",
                        triage="show" if "secure" in missing_flags else "review",
                        file=str(res.url),
                    )
                )

        # CORS reflection test
        try:
            cors_res = await client.get(base, headers={"Origin": "https://cors-probe.invalid"})
            acao = cors_res.headers.get("access-control-allow-origin", "")
            acac = cors_res.headers.get("access-control-allow-credentials", "").lower()
            if acao == "https://cors-probe.invalid" and acac == "true":
                findings.append(
                    _make_finding(
                        fid="cors-origin-reflection",
                        title="CORS reflects arbitrary Origin with credentials",
                        severity="critical",
                        category="blackbox",
                        description="Server echoes arbitrary Origin alongside Access-Control-Allow-Credentials: true.",
                        remediation="Validate Origin against an explicit trusted domain allowlist.",
                        triage="show",
                        file=base,
                        cwe="CWE-942",
                    )
                )
        except Exception:
            pass

        # Exposed path checks
        origin = f"{parsed.scheme}://{parsed.netloc}"
        probe_paths = [
            ("/.env", "Exposed .env file", "critical"),
            ("/.git/config", "Exposed .git/config repository metadata", "high"),
            ("/openapi.json", "Public OpenAPI schema", "info"),
            ("/swagger.json", "Public Swagger schema", "info"),
            ("/.well-known/security.txt", "Security policy (.well-known/security.txt)", "info"),
        ]
        for p, label, sev in probe_paths:
            try:
                pr = await client.get(f"{origin}{p}", follow_redirects=False)
                if pr.status_code == 200 and len(pr.text.strip()) > 0:
                    if p == "/.env" and "=" not in pr.text:
                        continue
                    if p == "/.git/config" and "[core]" not in pr.text:
                        continue
                    if p in {"/openapi.json", "/swagger.json"} and "openapi" not in pr.text.lower() and "swagger" not in pr.text.lower():
                        continue
                    is_crit = sev in {"critical", "high"}
                    findings.append(
                        _make_finding(
                            fid=f"exposed-{re.sub(r'[^a-z0-9]+', '-', p).strip('-')}",
                            title=f"{label} ({p})",
                            severity=sev,
                            category="blackbox",
                            description=f"GET {p} returned HTTP 200 ({len(pr.text)} bytes).",
                            remediation="Block public access to sensitive config files and internal metadata.",
                            triage="show" if is_crit else "hide",
                            confidence="high" if is_crit else "low",
                            evidence_strength="confirmed" if is_crit else "weak",
                            file=f"{origin}{p}",
                            snippet=pr.text[:140].replace("\n", " "),
                        )
                    )
            except Exception:
                continue

    steps.append(f"Completed live probe ({len(findings)} finding(s))")
    return {"target": base, "findings": findings, "components": [], "steps": steps}


# ---------- Real GitHub Repo Posture + Manifest OSV Audit ----------


def _parse_github_slug(raw: str) -> str:
    cleaned = raw.strip().rstrip("/")
    if cleaned.endswith(".git"):
        cleaned = cleaned[:-4]
    if "github.com/" in cleaned:
        cleaned = cleaned.split("github.com/", 1)[1]
    parts = [p for p in cleaned.split("/") if p]
    if len(parts) < 2:
        raise ValueError("Provide a GitHub repository as 'owner/repo' or 'https://github.com/owner/repo'.")
    return f"{parts[0]}/{parts[1]}"


async def scan_github(repo_input: str, github_token: str | None = None) -> dict[str, Any]:
    slug = _parse_github_slug(repo_input)
    steps: list[str] = [f"Connecting to GitHub API for {slug}"]
    findings: list[dict[str, Any]] = []
    components: list[dict[str, str]] = []

    api_headers = {"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-Shield/1.0"}
    if github_token and github_token.strip():
        api_headers["Authorization"] = f"Bearer {github_token.strip()}"

    async with httpx.AsyncClient(timeout=12.0, headers=api_headers) as client:
        repo_res = await client.get(f"https://api.github.com/repos/{slug}")
        if repo_res.status_code == 404:
            raise ValueError(f"Repository '{slug}' not found (if private, provide a GitHub token).")
        if repo_res.status_code in (401, 403):
            raise ValueError("GitHub API access denied or rate-limited; supply a valid personal access token.")
        if repo_res.status_code != 200:
            raise ValueError(f"GitHub API returned HTTP {repo_res.status_code}.")

        repo = repo_res.json()
        default_branch = repo.get("default_branch", "main")
        steps.append(f"Loaded {slug} (visibility={repo.get('visibility', 'public')}, branch={default_branch}, stars={repo.get('stargazers_count', 0)})")

        if repo.get("archived"):
            findings.append(
                _make_finding(
                    fid="gh-archived-repo",
                    title="Repository is archived",
                    severity="info",
                    category="github-posture",
                    description="Archived repositories do not receive security patches.",
                    remediation="Ensure archived code is retired from active production.",
                    triage="review",
                    file=slug,
                )
            )

        if not repo.get("license"):
            findings.append(
                _make_finding(
                    fid="gh-missing-license",
                    title="No repository license detected",
                    severity="info",
                    category="github-posture",
                    description="Missing LICENSE metadata can complicate compliance & SBOM attribution.",
                    remediation="Add a standard LICENSE file to the repository root.",
                    triage="hide",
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
                        description="Secret scanning prevents accidental credential commits.",
                        remediation="Enable secret scanning & push protection in Repository Settings.",
                        triage="show",
                        file=slug,
                    )
                )

        # Inspect GitHub Actions workflows
        wf_res = await client.get(f"https://api.github.com/repos/{slug}/contents/.github/workflows")
        if wf_res.status_code == 200 and isinstance(wf_res.json(), list):
            workflows = [w for w in wf_res.json() if isinstance(w, dict) and w.get("name", "").endswith((".yml", ".yaml"))]
            steps.append(f"Auditing {len(workflows)} GitHub Actions workflow(s)")
            for wf in workflows[:8]:
                wf_path = wf.get("path", wf.get("name", "workflow.yml"))
                file_res = await client.get(f"https://api.github.com/repos/{slug}/contents/{wf_path}")
                if file_res.status_code != 200:
                    continue
                try:
                    wf_text = base64.b64decode(file_res.json().get("content", "")).decode("utf-8", errors="replace")
                except Exception:
                    continue

                if "pull_request_target" in wf_text:
                    findings.append(
                        _make_finding(
                            fid=f"gh-prt-{wf.get('name')}",
                            title=f"pull_request_target trigger in {wf_path}",
                            severity="high",
                            category="github-posture",
                            description="pull_request_target executes with write tokens; checking out untrusted PR code risks pwn-request.",
                            remediation="Use pull_request or avoid checking out PR head refs with privileged tokens.",
                            triage="show",
                            file=wf_path,
                            cwe="CWE-284",
                        )
                    )
                if re.search(r"uses:\s*[^@\s]+@(main|master)\b", wf_text):
                    findings.append(
                        _make_finding(
                            fid=f"gh-unpinned-action-{wf.get('name')}",
                            title=f"Unpinned action ref (@main/@master) in {wf_path}",
                            severity="medium",
                            category="github-posture",
                            description="Mutable branch tags allow upstream action compromises to run in CI.",
                            remediation="Pin third-party actions to full 40-char commit SHAs.",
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
                            description="Piping remote downloads directly into shell skips checksum verification.",
                            remediation="Verify downloaded binaries with SHA-256 before execution.",
                            triage="show",
                            file=wf_path,
                        )
                    )
        else:
            steps.append("No .github/workflows directory found")

        # Automatically scan root dependency manifests via OSV.dev if present
        for manifest_path in ("package.json", "requirements.txt", "frontend/package.json", "backend/requirements.txt"):
            m_res = await client.get(f"https://api.github.com/repos/{slug}/contents/{manifest_path}")
            if m_res.status_code == 200 and isinstance(m_res.json(), dict) and m_res.json().get("content"):
                try:
                    raw_manifest = base64.b64decode(m_res.json()["content"]).decode("utf-8", errors="replace")
                    dep_scan = await scan_dependencies(raw_manifest, manifest_name=manifest_path)
                    findings.extend(dep_scan["findings"])
                    components.extend(dep_scan["components"])
                    steps.append(f"Scanned {manifest_path} ({len(dep_scan['components'])} pkg(s), {len(dep_scan['findings'])} OSV finding(s))")
                except Exception:
                    continue

    return {"target": slug, "findings": findings, "components": components, "steps": steps}


# ---------- Policy Gate & Release Evidence ----------


def compute_risk_score(findings: list[dict[str, Any]]) -> int:
    weights = {"critical": 28, "high": 16, "medium": 7, "low": 2, "info": 0}
    return min(100, sum(weights.get(f.get("severity", "info"), 0) for f in findings))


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
                        "name": "RedLoop AppSec Scanner",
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
            "purl": f"pkg:{c.get('ecosystem', 'generic').lower()}/{c['name']}" + (f"@{c['version']}" if c.get("version") else ""),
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
            "tools": [{"name": "RedLoop AppSec Scanner", "version": "0.1.0"}],
            "component": {"type": "application", "name": target},
        },
        "components": bom_components,
        "vulnerabilities": vulns,
    }


def build_openvex(target: str, findings: list[dict[str, Any]]) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    statements = [
        {
            "vulnerability": {"name": f["id"]},
            "products": [{"@id": target}],
            "status": "not_affected" if f.get("triage") == "hide" else "affected" if f["severity"] in {"critical", "high"} else "under_investigation",
            "impact_statement": f["description"],
            "timestamp": now,
        }
        for f in findings
    ]
    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"urn:redloop:vex:{_fingerprint([target, now])}",
        "author": "RedLoop AppSec Scanner",
        "timestamp": now,
        "version": 1,
        "statements": statements,
    }


def build_fix_brief(target: str, policy: dict[str, Any], findings: list[dict[str, Any]]) -> str:
    lines = [
        f"# AppSec Scanner Fix Brief — `{target}`",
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
