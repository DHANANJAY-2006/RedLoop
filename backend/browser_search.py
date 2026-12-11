"""RedLoop Cyber Browser Smart Search Engine (/api/search).

Strictly scoped to cybersecurity tools, live threat intelligence (public IPs,
malware hashes, CVEs/GHSAs, GitHub repositories, public URLs), and security /
software engineering technologies. Off-topic non-tech/non-security queries are
politely rejected with scope guidance.
"""

from __future__ import annotations

import ipaddress
import re
import ssl
import socket
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from forensics import is_public_ip
from shield import validate_public_url

CVE_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|OSV-\d{4}-\d+)$", re.I)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HASH_RE = re.compile(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{64})$")
REPO_RE = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/.*)?$", re.I)
PKG_VER_RE = re.compile(r"^(?:(npm|pypi|go|cargo):)?([A-Za-z0-9_.\-/]+)(?:@([A-Za-z0-9_.\-]+))?$", re.I)

RELOOP_TOOLS_INDEX: list[dict[str, Any]] = [
    {
        "id": "tool-arena",
        "title": "Red-Arena · Autonomous Purple-Team Simulation",
        "category": "RedLoop Workspace",
        "view": "arena",
        "subMode": None,
        "summary": "Runs an autonomous Red AI attacker against an intentionally vulnerable sandbox (/t), while a Blue AI analyst writes a Sigma YAML rule graded against 200 benign access logs.",
        "tags": ["arena", "purple team", "red team", "blue team", "sigma", "sqli", "path traversal", "brute force", "simulation", "claude", "attack"],
    },
    {
        "id": "tool-shield-code",
        "title": "Red-Shield · Code Audit (SAST & Secrets)",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "code",
        "summary": "Multi-file static security analyzer scanning code for AWS/GitHub/AI/Slack secrets, PEM keys, SQL injection, eval(), SSRF, path traversal, JWT bypasses, and DOM XSS with CWE IDs.",
        "tags": ["shield", "sast", "code audit", "secrets", "aws key", "sql injection", "xss", "ssrf", "jwt", "static analysis", "sarif"],
    },
    {
        "id": "tool-shield-deps",
        "title": "Red-Shield · Dependency CVE Audit (OSV.dev)",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "dependencies",
        "summary": "Parses package.json, package-lock.json, requirements.txt, go.mod, and Cargo.toml manifests against live OSV.dev advisories and generates CycloneDX 1.5 SBOM + OpenVEX evidence.",
        "tags": ["dependencies", "osv", "cve", "sbom", "cyclonedx", "openvex", "npm", "pypi", "package.json", "requirements.txt", "supply chain"],
    },
    {
        "id": "tool-shield-url",
        "title": "Red-Shield · Live Probe (HTTP / TLS / Headers)",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "url",
        "summary": "SSRF-guarded blackbox HTTP & TLS scanner verifying certificate expiry, HSTS, CSP, X-Frame-Options, cookie flags, untrusted CORS reflection, and exposed /.env or /.git/config paths.",
        "tags": ["live probe", "url", "http", "https", "tls", "ssl", "headers", "csp", "hsts", "cors", "cookies", "dast", "web"],
    },
    {
        "id": "tool-shield-gh",
        "title": "Red-Shield · GitHub Posture & Actions CI Audit",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "github",
        "summary": "Audits public or private GitHub repos for repository posture, risky .github/workflows patterns (pull_request_target, @main actions, curl|sh), and root manifest CVEs.",
        "tags": ["github", "actions", "ci", "cd", "workflow", "posture", "repo", "pat", "supply chain"],
    },
    {
        "id": "tool-eye",
        "title": "Red-Eye · Digital Forensics & Incident Lab",
        "category": "RedLoop Workspace",
        "view": "eye",
        "subMode": None,
        "summary": "Multi-file artifact ingestion (LOG, JSON, CSV, .REG, XML, .PCAP, .PCAPNG) with SHA-256 chain of custody, 21 MITRE ATT&CK rules, attack chains, Shodan InternetDB & MalwareBazaar IOCs, and Case Copilot.",
        "tags": ["eye", "forensics", "dfir", "pcap", "pcapng", "wireshark", "mitre", "shodan", "malwarebazaar", "abuseipdb", "timeline", "rag", "ioc", "anomaly", "log"],
    },
    {
        "id": "tool-gold",
        "title": "Red-Gold · Behavioral Model & Access Boundaries",
        "category": "RedLoop Workspace",
        "view": "gold",
        "subMode": "url",
        "summary": "Passively crawls public URLs or ingests HAR 1.2 / Nginx logs, sanitizes credentials, reconstructs SYNTRIX workflows, builds GHOSTTRACE Role × Resource matrices, imports Burp/ZAP/SARIF, and scores trust boundaries.",
        "tags": ["gold", "syntrix", "ghosttrace", "har", "nginx", "burp", "zap", "semgrep", "trivy", "idor", "rbac", "access control", "graph", "crawl"],
    },
    {
        "id": "tool-gpt",
        "title": "Red-GPT · Security Copilot (Under Construction)",
        "category": "RedLoop Workspace",
        "view": "gpt",
        "subMode": None,
        "summary": "Planned conversational assistant to explain RedLoop findings and assist detection engineering inside authorized workflows.",
        "tags": ["gpt", "copilot", "assistant", "ai", "chat"],
    },
]

TECH_KB: list[dict[str, Any]] = [
    {
        "title": "SQL Injection (SQLi · CWE-89)",
        "category": "Web Vulnerability",
        "summary": "Occurs when untrusted user input is concatenated directly into SQL queries, letting attackers alter database logic or dump tables. Always mitigate using parameterized prepared statements.",
        "recommendedView": "arena",
        "tags": ["sqli", "sql injection", "cwe-89", "database", "sqlite", "postgres", "mysql", "sqlmap"],
    },
    {
        "title": "Cross-Site Scripting (XSS · CWE-79)",
        "category": "Web Vulnerability",
        "summary": "Injecting untrusted JavaScript into browser DOM (e.g. innerHTML). Prevent with contextual output encoding, safe React JSX binding, and strict Content-Security-Policy (CSP) headers.",
        "recommendedView": "shield",
        "tags": ["xss", "cross site scripting", "innerhtml", "csp", "dom", "cwe-79", "javascript"],
    },
    {
        "title": "Server-Side Request Forgery (SSRF · CWE-918)",
        "category": "Server Vulnerability",
        "summary": "Tricking a server into making outbound HTTP requests toward internal hosts (127.0.0.1, RFC1918 networks, or cloud metadata 169.254.169.254). Defend with scheme/DNS IP allowlisting before connecting.",
        "recommendedView": "shield",
        "tags": ["ssrf", "server side request forgery", "metadata", "169.254.169.254", "cwe-918", "localhost"],
    },
    {
        "title": "Broken Object Level Authorization / IDOR (OWASP API1)",
        "category": "Authorization & Logic",
        "summary": "Allowing an authenticated user to access another account's records simply by modifying an object ID (e.g. /api/orders/1042) without verifying server-side ownership.",
        "recommendedView": "gold",
        "tags": ["idor", "bola", "access control", "authorization", "owasp", "api", "rbac", "privilege escalation"],
    },
    {
        "title": "Path Traversal / Directory Traversal (CWE-22)",
        "category": "File System Vulnerability",
        "summary": "Using '../' dot-dot-slash sequences in filename parameters to escape web roots and read arbitrary files like /etc/passwd or secrets. Mitigate with canonical path resolution checks.",
        "recommendedView": "arena",
        "tags": ["path traversal", "directory traversal", "lfi", "cwe-22", "../", "files"],
    },
    {
        "title": "Sigma Detection Rules",
        "category": "Detection Engineering",
        "summary": "Open, vendor-neutral YAML signature format for log detections. Write once with selection blocks and modifiers (|contains, |re) and deploy across Splunk, Elastic, Sentinel, or Red-Arena.",
        "recommendedView": "arena",
        "tags": ["sigma", "yaml", "siem", "soc", "detection", "rule", "blue team", "splunk", "elastic"],
    },
    {
        "title": "MITRE ATT&CK Framework",
        "category": "Threat Intelligence",
        "summary": "Globally standardized taxonomy of adversary Tactics (why: Persistence, Privilege Escalation, Exfiltration) and Techniques (how: T1110 Brute Force, T1059 Command Execution). Red-Eye runs 21 rules.",
        "recommendedView": "eye",
        "tags": ["mitre", "att&ck", "attack", "tactics", "techniques", "t1110", "t1059", "threat matrix"],
    },
    {
        "title": "PCAP & PCAPNG Packet Captures",
        "category": "Network Forensics",
        "summary": "Binary file formats capturing raw network Ethernet/IPv4/TCP/UDP frames (generated by Wireshark or tcpdump). Red-Eye parses both classic .pcap and modern .pcapng blocks purely in Python.",
        "recommendedView": "eye",
        "tags": ["pcap", "pcapng", "wireshark", "tcpdump", "packet", "network", "forensics", "tcp", "udp"],
    },
    {
        "title": "OSV.dev, SARIF 2.1.0, CycloneDX SBOM & OpenVEX",
        "category": "AppSec Standards",
        "summary": "Open-source security exchange standards: OSV queries CVE advisories, SARIF reports code flaws, CycloneDX inventories all dependencies (SBOM), and OpenVEX declares exploitability.",
        "recommendedView": "shield",
        "tags": ["osv", "sarif", "cyclonedx", "sbom", "openvex", "cve", "sca", "trivy", "semgrep"],
    },
    {
        "title": "CORS, HSTS, CSP & HttpOnly Cookies",
        "category": "Browser & Transport Security",
        "summary": "Core HTTP browser defenses: HSTS enforces HTTPS, CSP restricts executable scripts, X-Frame-Options blocks clickjacking, CORS controls cross-origin reads, and HttpOnly/SameSite protect session cookies.",
        "recommendedView": "shield",
        "tags": ["cors", "hsts", "csp", "cookie", "httponly", "samesite", "headers", "clickjacking", "tls", "ssl", "https"],
    },
    {
        "title": "HAR 1.2 (HTTP Archive) & Nginx Access Logs",
        "category": "Web Telemetry",
        "summary": "JSON traces recorded by browser DevTools Network tabs (HAR) or server reverse proxies (Nginx/Apache). Red-Gold sanitizes tokens from these traces to infer workflows and Role × URL boundaries.",
        "recommendedView": "gold",
        "tags": ["har", "nginx", "apache", "access log", "devtools", "http archive", "trace"],
    },
    {
        "title": "Kali Linux Security Ecosystem Tools",
        "category": "Security Tooling Reference",
        "summary": "Common Kali categories mirrored in RedLoop: Recon (Shodan, Nmap), Web/AppSec (Burp Suite, OWASP ZAP, SQLmap, Semgrep, Trivy -> Red-Shield/Red-Gold), Forensics (Wireshark/tcpdump -> Red-Eye), Purple Sim (Red-Arena).",
        "recommendedView": "shield",
        "tags": ["kali", "kali linux", "nmap", "burp", "zap", "metasploit", "hydra", "nikto", "gobuster", "tool", "tools"],
    },
    {
        "title": "FastAPI, Next.js 16, React 19 & Vercel Services",
        "category": "RedLoop Architecture Stack",
        "summary": "RedLoop runs a TypeScript + Next.js 16 + Tailwind v4 frontend paired with an async Python 3.12 + FastAPI backend and Flask sandbox, routed together under one domain via vercel.json Services.",
        "recommendedView": "home",
        "tags": ["fastapi", "nextjs", "next.js", "react", "typescript", "python", "flask", "tailwind", "vercel", "uvicorn", "architecture", "stack"],
    },
    {
        "title": "JWT (JSON Web Token) Security",
        "category": "Authentication Technology",
        "summary": "Signed stateless auth tokens ('eyJ...'). Never verify with 'alg=none' or 'verify_signature=False' (flagged by Red-Shield), and always scrub Bearer JWTs from persisted logs (done by Red-Gold).",
        "recommendedView": "shield",
        "tags": ["jwt", "json web token", "oauth", "auth", "authentication", "bearer", "token"],
    },
    {
        "title": "Shodan InternetDB & MalwareBazaar",
        "category": "Live Threat Intelligence",
        "summary": "Free real-time security APIs used by Red-Eye and RedLoop Search: Shodan InternetDB exposes open ports/hostnames/CVEs for public IPs, and MalwareBazaar verifies MD5/SHA-256 malware file hashes.",
        "recommendedView": "eye",
        "tags": ["shodan", "internetdb", "malwarebazaar", "abuseipdb", "threat intel", "ip", "hash", "malware"],
    },
]

CYBER_TECH_HINT_WORDS = {
    "security", "cyber", "hack", "exploit", "vuln", "vulnerability", "bug", "attack", "defense",
    "code", "python", "javascript", "typescript", "react", "next", "nextjs", "fastapi", "flask",
    "api", "http", "https", "tls", "ssl", "dns", "tcp", "udp", "ip", "port", "firewall", "waf",
    "linux", "kali", "windows", "registry", "terminal", "shell", "bash", "docker", "vercel", "cloud",
    "server", "backend", "frontend", "database", "sql", "sqli", "xss", "csrf", "ssrf", "idor",
    "rce", "lfi", "jwt", "auth", "oauth", "token", "secret", "password", "hash", "sha256", "md5",
    "cve", "cwe", "osv", "sbom", "sarif", "vex", "openvex", "cyclonedx", "sigma", "mitre", "att&ck",
    "siem", "soc", "dfir", "forensic", "forensics", "pcap", "pcapng", "wireshark", "tcpdump", "log",
    "har", "nginx", "apache", "burp", "zap", "semgrep", "trivy", "nmap", "shodan", "malware",
    "ransomware", "phishing", "botnet", "trojan", "redloop", "arena", "shield", "eye", "gold", "gpt",
    "syntrix", "ghosttrace", "cors", "csp", "hsts", "cookie", "npm", "pypi", "cargo", "golang",
    "package", "dependency", "git", "github", "workflow", "ci", "yaml", "json", "regex", "encryption",
    "ai", "llm", "claude", "gemini", "rag", "tool", "tools", "tech", "technology", "browser",
}


def _match_local_kb(query: str) -> list[dict[str, Any]]:
    ql = query.lower().strip()
    tokens = [t for t in re.split(r"[\s,:/?=&+\-]+", ql) if len(t) >= 2]
    scored_tools: list[tuple[int, dict[str, Any]]] = []
    scored_kb: list[tuple[int, dict[str, Any]]] = []

    def _score_entry(item: dict[str, Any]) -> int:
        hay = f"{item['title']} {item['summary']} {' '.join(item['tags'])}".lower()
        score = 0
        if len(ql) >= 4 and re.search(rf"\b{re.escape(ql)}\b", hay):
            score += 8
        for tag in item["tags"]:
            if ql == tag or re.search(rf"\b{re.escape(tag)}\b", ql):
                score += 6
        for tok in tokens:
            if re.search(rf"\b{re.escape(tok)}\b", hay):
                score += 3
        return score

    for item in RELOOP_TOOLS_INDEX:
        sc = _score_entry(item)
        if sc > 0:
            scored_tools.append((sc, item))

    for item in TECH_KB:
        sc = _score_entry(item)
        if sc > 0:
            scored_kb.append((sc, item))

    scored_tools.sort(key=lambda x: -x[0])
    scored_kb.sort(key=lambda x: -x[0])

    results: list[dict[str, Any]] = []
    for _, t in scored_tools[:4]:
        results.append(
            {
                "kind": "tool",
                "title": t["title"],
                "badge": t["category"],
                "summary": t["summary"],
                "actionView": t["view"],
                "actionSubMode": t["subMode"],
                "actionLabel": f"Open {t['title'].split('·')[0].strip()} →",
            }
        )
    for _, k in scored_kb[:5]:
        results.append(
            {
                "kind": "knowledge",
                "title": k["title"],
                "badge": k["category"],
                "summary": k["summary"],
                "actionView": k["recommendedView"],
                "actionSubMode": None,
                "actionLabel": f"Inspect in Red-{k['recommendedView'].title()} →" if k["recommendedView"] != "home" else "Open Browser Home",
            }
        )
    return results


async def _quick_url_preview(raw_url: str) -> dict[str, Any]:
    validated = validate_public_url(raw_url)
    parsed = urlparse(validated)
    host = parsed.hostname or ""
    tls_info = None
    if parsed.scheme == "https" and host:
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, parsed.port or 443), timeout=3.5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
                    issuer = dict(x[0] for x in cert.get("issuer", ()))
                    tls_info = f"{ssock.version()} · {issuer.get('organizationName') or issuer.get('commonName') or 'Verified CA'}"
        except Exception as exc:
            tls_info = f"TLS notice: {exc}"

    t0 = time.monotonic()
    async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
        resp = await client.get(validated, headers={"User-Agent": "RedLoop-SecBrowser/2.0"})
    ms = round((time.monotonic() - t0) * 1000)

    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    present = [h for h in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options") if h in hdrs]
    title_m = re.search(r"<title[^>]*>(.*?)</title>", resp.text[:40_000], re.I | re.S)
    page_title = re.sub(r"\s+", " ", title_m.group(1)).strip() if title_m else parsed.netloc

    return {
        "kind": "live_url",
        "title": f"{page_title} ({validated})",
        "badge": f"HTTP {resp.status_code} · {ms}ms",
        "summary": f"Live Target Recon — TLS: {tls_info or 'HTTP (no TLS)'} · Server: {hdrs.get('server', 'hidden')} · Security headers present: {len(present)}/4 ({', '.join(present) or 'none'}).",
        "targetValue": validated,
        "actions": [
            {"label": "Full Scan in Red-Shield Live Probe →", "view": "shield", "subMode": "url", "target": validated},
            {"label": "Crawl Boundaries in Red-Gold →", "view": "gold", "subMode": "url", "target": validated},
        ],
    }


async def run_browser_search(raw_query: str) -> dict[str, Any]:
    q = (raw_query or "").strip()
    if not q:
        raise ValueError("Enter a cybersecurity tool, CVE, IPv4, GitHub repo, hash, or public https:// URL.")

    results: list[dict[str, Any]] = []
    intent = "tech_or_tool"
    scope_blocked = False

    # 1. Public IPv4 Address -> Live Shodan InternetDB
    if IPV4_RE.match(q):
        intent = "ip_intel"
        try:
            ipaddress.ip_address(q)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 address: {q}") from exc

        if not is_public_ip(q):
            results.append(
                {
                    "kind": "intel_ip",
                    "title": f"{q} — Private / Loopback Address",
                    "badge": "RFC1918 / LOCAL",
                    "summary": "This is a non-public internal IP address. RedLoop does not transmit private IPs to external threat feeds.",
                    "actionView": "eye",
                    "actionLabel": "Analyze Logs in Red-Eye →",
                }
            )
        else:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.get(f"https://internetdb.shodan.io/{q}")
                if r.status_code == 200:
                    d = r.json()
                    ports = ", ".join(str(p) for p in (d.get("ports") or [])) or "none indexed"
                    hosts = ", ".join(d.get("hostnames") or []) or "no PTR hostnames"
                    vulns = ", ".join(d.get("vulns") or []) or "none listed"
                    tags = ", ".join(d.get("tags") or []) or "none"
                    results.append(
                        {
                            "kind": "intel_ip",
                            "title": f"IP Threat Intel · {q}",
                            "badge": "Shodan InternetDB (Live)",
                            "summary": f"Hostnames: {hosts} | Open Ports: {ports} | Tags: {tags} | Known CVEs: {vulns}",
                            "actionView": "eye",
                            "actionLabel": "Open Red-Eye Forensics →",
                        }
                    )
                else:
                    results.append(
                        {
                            "kind": "intel_ip",
                            "title": f"IP Lookup · {q}",
                            "badge": f"Shodan HTTP {r.status_code}",
                            "summary": "No exposed services or historical ports currently indexed in Shodan InternetDB for this IP.",
                            "actionView": "eye",
                            "actionLabel": "Open Red-Eye Forensics →",
                        }
                    )

    # 2. Malware Hash (MD5 / SHA-256) -> Live MalwareBazaar
    elif HASH_RE.match(q):
        intent = "hash_intel"
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": q})
            if r.status_code == 200:
                j = r.json()
                if j.get("query_status") == "ok" and j.get("data"):
                    item = j["data"][0]
                    results.append(
                        {
                            "kind": "intel_hash",
                            "title": f"Malware Match · {item.get('signature') or 'Flagged Sample'}",
                            "badge": "MalwareBazaar (MALICIOUS)",
                            "summary": f"Hash: {q[:20]}... | File Type: {item.get('file_type')} | Reporter: {item.get('reporter')} | Tags: {', '.join(item.get('tags') or [])}",
                            "actionView": "eye",
                            "actionLabel": "Investigate in Red-Eye →",
                        }
                    )
                else:
                    results.append(
                        {
                            "kind": "intel_hash",
                            "title": f"Hash Lookup · {q[:24]}...",
                            "badge": "MalwareBazaar (Not Found)",
                            "summary": f"Query status: {j.get('query_status', 'hash_not_found')}. Not present in Abuse.ch MalwareBazaar known-malware feed.",
                            "actionView": "eye",
                            "actionLabel": "Open Red-Eye Forensics →",
                        }
                    )

    # 3. CVE / GHSA / OSV ID -> Live OSV.dev
    elif CVE_RE.match(q):
        intent = "cve_lookup"
        vid = q.upper() if q.lower().startswith(("cve-", "osv-")) else q
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.get(f"https://api.osv.dev/v1/vulns/{vid}")
            if r.status_code == 200:
                v = r.json()
                aliases = ", ".join(v.get("aliases") or []) or "none"
                pkgs = [str((a.get("package") or {}).get("name") or "") for a in (v.get("affected") or [])[:5]]
                pkg_txt = ", ".join([p for p in pkgs if p]) or "multiple / see advisory"
                results.append(
                    {
                        "kind": "cve",
                        "title": f"{v.get('id')} — {v.get('summary') or 'Security Advisory'}",
                        "badge": "OSV.dev (Live)",
                        "summary": f"Aliases: {aliases} | Affected Packages: {pkg_txt} | Details: {str(v.get('details') or '')[:220]}",
                        "actionView": "shield",
                        "actionSubMode": "dependencies",
                        "actionLabel": "Scan Manifest in Red-Shield →",
                    }
                )
            else:
                results.append(
                    {
                        "kind": "cve",
                        "title": f"Advisory {vid} not found in OSV.dev",
                        "badge": f"HTTP {r.status_code}",
                        "summary": "Verify the CVE/GHSA identifier format or upload your dependency manifest inside Red-Shield Dependencies.",
                        "actionView": "shield",
                        "actionSubMode": "dependencies",
                        "actionLabel": "Open Red-Shield Dependencies →",
                    }
                )

    # 4. GitHub Repository (owner/repo or github.com/owner/repo)
    elif REPO_RE.match(q) and not q.startswith(("http://", "https://")) or "github.com/" in q.lower():
        m = REPO_RE.match(q)
        if m:
            intent = "github_repo"
            slug = m.group(1)
            async with httpx.AsyncClient(timeout=6.0) as client:
                r = await client.get(
                    f"https://api.github.com/repos/{slug}",
                    headers={"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-SecBrowser"},
                )
                if r.status_code == 200:
                    repo = r.json()
                    results.append(
                        {
                            "kind": "github",
                            "title": f"GitHub · {repo.get('full_name')}",
                            "badge": f"{repo.get('language') or 'Repo'} · ★ {repo.get('stargazers_count', 0)}",
                            "summary": f"{repo.get('description') or 'Public repository.'} | Default branch: {repo.get('default_branch')} | License: {(repo.get('license') or {}).get('spdx_id') or 'unspecified'}",
                            "actionView": "shield",
                            "actionSubMode": "github",
                            "actionTarget": slug,
                            "actionLabel": f"Audit {slug} in Red-Shield →",
                        }
                    )
                else:
                    results.append(
                        {
                            "kind": "github",
                            "title": f"GitHub · {slug}",
                            "badge": f"HTTP {r.status_code}",
                            "summary": "Unable to fetch public metadata (private repository or GitHub rate limit). Run audit inside Red-Shield with an optional Personal Access Token.",
                            "actionView": "shield",
                            "actionSubMode": "github",
                            "actionTarget": slug,
                            "actionLabel": f"Audit {slug} in Red-Shield →",
                        }
                    )

    # 5. Live URL or Domain (https://... or foo.com / foo.org)
    elif q.startswith(("http://", "https://")) or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?:/.*)?", q):
        intent = "url_probe"
        results.append(await _quick_url_preview(q))

    # 6. Strictly Scoped Cybersecurity Tools & Technology Search
    else:
        local_matches = _match_local_kb(q)
        tokens = set(re.split(r"[\s,:/?=&+\-]+", q.lower()))
        has_cyber_signal = bool(local_matches) or bool(tokens & CYBER_TECH_HINT_WORDS)
        if not has_cyber_signal:
            intent = "out_of_scope"
            scope_blocked = True
        else:
            intent = "tech_or_tool"
            results.extend(local_matches)
            if not results:
                results.append(
                    {
                        "kind": "knowledge",
                        "title": f"RedLoop Cyber & Tech Index — '{q}'",
                        "badge": "Security & Tech Scope",
                        "summary": "This query matches security/technology terminology. Choose a RedLoop module below or search a specific CVE (CVE-2021-44228), public IP (1.1.1.1), GitHub repo (pallets/flask), or https:// URL for live results.",
                        "actionView": "shield",
                        "actionLabel": "Open Red-Shield →",
                    }
                )

    return {
        "query": q,
        "intent": intent,
        "scopeBlocked": scope_blocked,
        "scopeMessage": (
            "RedLoop SecBrowser Search strictly indexes Cybersecurity Tools, Vulnerabilities (CVEs), Threat Indicators (IPs / File Hashes), GitHub Repositories, Public Web Targets, and Engineering Technologies only."
            if scope_blocked
            else None
        ),
        "suggestions": ["1.1.1.1", "GHSA-29mw-wpgm-hmr9", "pallets/flask", "https://example.com", "SQL Injection", "MITRE ATT&CK"],
        "results": results,
    }
