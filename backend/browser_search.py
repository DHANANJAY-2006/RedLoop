"""RedLoop Cyber Browser Smart Search & Webpage Reader Engine (/api/search).

Supports two core Chrome-like capabilities strictly scoped to Cybersecurity,
Tools, Threat Intelligence, and Engineering Technology:
1. Direct URL Browsing (https://... or domain.tld): fetches public webpage
   cleanly (SSRF-guarded) and extracts page title, headings, readable text
   snippets, outbound clickable links, plus quick TLS/HTTP security posture.
2. Google-Style Search & Threat Intel: routes IPs -> Shodan InternetDB,
   CVEs/GHSAs -> OSV.dev, Hashes -> MalwareBazaar, Repos -> GitHub API, and
   Cyber/Tech keywords -> RedLoop Tools + GitHub Repo Search + Wikipedia Tech/Cyber
   encyclopedia articles. Blocks non-tech/off-topic queries cleanly.
"""

from __future__ import annotations

import html
import ipaddress
import re
import ssl
import socket
import time
from typing import Any
from urllib.parse import urljoin, urlparse

import httpx

from forensics import is_public_ip
from shield import validate_public_url

CVE_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|OSV-\d{4}-\d+)$", re.I)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HASH_RE = re.compile(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{64})$")
REPO_RE = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/.*)?$", re.I)

RELOOP_TOOLS_INDEX: list[dict[str, Any]] = [
    {
        "title": "Red-Arena · Autonomous Purple-Team Simulation",
        "breadcrumb": "redloop.sec › tools › red-arena",
        "category": "RedLoop Tool",
        "view": "arena",
        "subMode": None,
        "summary": "Runs an autonomous Red AI attacker against a sandboxed target (/t) while Blue AI writes Sigma YAML rules graded against 200 benign traffic logs.",
        "tags": ["arena", "purple team", "red team", "blue team", "sigma", "sqli", "path traversal", "brute force", "simulation", "attack"],
    },
    {
        "title": "Red-Shield · Code Audit (SAST & Secrets)",
        "breadcrumb": "redloop.sec › tools › red-shield › code-audit",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "code",
        "summary": "Multi-file static code analyzer detecting leaked AWS/GitHub/AI/Slack secrets, PEM keys, SQL injection, eval(), SSRF, path traversal, JWT bypasses, and DOM XSS.",
        "tags": ["shield", "sast", "code audit", "secrets", "aws key", "sql injection", "xss", "ssrf", "jwt", "static analysis", "sarif"],
    },
    {
        "title": "Red-Shield · Dependency CVE Audit (OSV.dev)",
        "breadcrumb": "redloop.sec › tools › red-shield › dependencies",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "dependencies",
        "summary": "Scans package.json, package-lock.json, requirements.txt, go.mod, and Cargo.toml against live OSV.dev CVEs and exports CycloneDX 1.5 SBOM + OpenVEX.",
        "tags": ["dependencies", "osv", "cve", "sbom", "cyclonedx", "openvex", "npm", "pypi", "package.json", "requirements.txt", "supply chain"],
    },
    {
        "title": "Red-Shield · Live Probe (HTTP / TLS / Headers)",
        "breadcrumb": "redloop.sec › tools › red-shield › live-probe",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "url",
        "summary": "Audits live HTTPS TLS certificates, HSTS, CSP, X-Frame-Options, cookie flags, CORS reflection, and exposed /.env or /.git/config paths.",
        "tags": ["live probe", "url", "http", "https", "tls", "ssl", "headers", "csp", "hsts", "cors", "cookies", "dast", "web"],
    },
    {
        "title": "Red-Shield · GitHub Posture & Actions CI Audit",
        "breadcrumb": "redloop.sec › tools › red-shield › github-audit",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "github",
        "summary": "Audits public or private GitHub repos for posture gaps, risky .github/workflows YAML triggers, and dependency CVEs.",
        "tags": ["github", "actions", "workflow", "posture", "repo", "pat", "supply chain"],
    },
    {
        "title": "Red-Eye · Digital Forensics & Incident Lab",
        "breadcrumb": "redloop.sec › tools › red-eye",
        "category": "RedLoop Tool",
        "view": "eye",
        "subMode": None,
        "summary": "Parses LOG, JSON, CSV, .REG, XML, .PCAP, and .PCAPNG files with SHA-256 chain of custody, 21 MITRE ATT&CK rules, Shodan InternetDB & MalwareBazaar IOCs.",
        "tags": ["eye", "forensics", "dfir", "pcap", "pcapng", "wireshark", "mitre", "shodan", "malwarebazaar", "abuseipdb", "timeline", "rag", "ioc", "anomaly", "log"],
    },
    {
        "title": "Red-Gold · Behavioral Model & Access Boundaries",
        "breadcrumb": "redloop.sec › tools › red-gold",
        "category": "RedLoop Tool",
        "view": "gold",
        "subMode": "url",
        "summary": "Crawls public URLs or sanitizes HAR/Nginx traces, reconstructs SYNTRIX workflows, builds GHOSTTRACE Role × URL permission matrices, and scores trust boundaries.",
        "tags": ["gold", "syntrix", "ghosttrace", "har", "nginx", "burp", "zap", "semgrep", "trivy", "idor", "rbac", "access control", "graph", "crawl"],
    },
    {
        "title": "Red-GPT · Security Copilot (Under Construction)",
        "breadcrumb": "redloop.sec › tools › red-gpt",
        "category": "RedLoop Tool",
        "view": "gpt",
        "subMode": None,
        "summary": "Upcoming conversational assistant for explaining RedLoop findings and tuning detection workflows.",
        "tags": ["gpt", "copilot", "assistant"],
    },
]

TECH_KB: list[dict[str, Any]] = [
    {
        "title": "SQL Injection (SQLi · CWE-89)",
        "breadcrumb": "owasp.org › vulnerabilities › sql-injection",
        "category": "Vulnerability Theory",
        "summary": "Occurs when untrusted input is concatenated directly into SQL queries. Mitigate with parameterized prepared statements instead of string concatenation.",
        "recommendedView": "arena",
        "tags": ["sqli", "sql injection", "cwe-89", "database", "sqlite", "postgres", "mysql", "sqlmap"],
    },
    {
        "title": "Cross-Site Scripting (XSS · CWE-79)",
        "breadcrumb": "owasp.org › vulnerabilities › xss",
        "category": "Web Security",
        "summary": "Injecting untrusted scripts into browser pages. Prevent with contextual escaping, safe framework bindings, and strict Content-Security-Policy (CSP).",
        "recommendedView": "shield",
        "tags": ["xss", "cross site scripting", "innerhtml", "csp", "dom", "cwe-79", "javascript"],
    },
    {
        "title": "Server-Side Request Forgery (SSRF · CWE-918)",
        "breadcrumb": "owasp.org › vulnerabilities › ssrf",
        "category": "Server Security",
        "summary": "Tricking servers into fetching internal resources (127.0.0.1, RFC1918 IPs, cloud metadata). Prevent via DNS resolution checks and strict URL allowlisting.",
        "recommendedView": "shield",
        "tags": ["ssrf", "server side request forgery", "metadata", "169.254.169.254", "cwe-918", "localhost"],
    },
    {
        "title": "Broken Object Level Authorization / IDOR (OWASP API1)",
        "breadcrumb": "owasp.org › api-security › idor-bola",
        "category": "Access Control",
        "summary": "Failing to check resource ownership when an authenticated caller swaps an ID (e.g. /orders/1042) to read another user's private records.",
        "recommendedView": "gold",
        "tags": ["idor", "bola", "access control", "authorization", "owasp", "rbac", "privilege escalation"],
    },
    {
        "title": "MITRE ATT&CK Framework",
        "breadcrumb": "attack.mitre.org › matrices › enterprise",
        "category": "Threat Intelligence",
        "summary": "Global knowledge base mapping real adversary Tactics and Techniques (T1110 Brute Force, T1059 Command Execution, T1486 Impact). Used across Red-Eye.",
        "recommendedView": "eye",
        "tags": ["mitre", "att&ck", "attack", "tactics", "techniques", "t1110", "t1059"],
    },
    {
        "title": "Sigma Detection Rules (YAML)",
        "breadcrumb": "sigmahq.io › specification",
        "category": "Detection Engineering",
        "summary": "Open, generic YAML signature format allowing defenders to describe suspicious log patterns once and convert them to SIEM queries.",
        "recommendedView": "arena",
        "tags": ["sigma", "yaml", "siem", "soc", "detection", "splunk", "elastic"],
    },
]

CYBER_TECH_HINT_WORDS = {
    "security", "cyber", "cybersecurity", "hack", "hacking", "exploit", "vuln", "vulnerability", "bug",
    "attack", "defense", "code", "coding", "programming", "python", "javascript", "typescript", "react",
    "next", "nextjs", "fastapi", "flask", "api", "http", "https", "tls", "ssl", "dns", "tcp", "udp",
    "ip", "port", "firewall", "waf", "linux", "kali", "ubuntu", "windows", "registry", "terminal", "shell",
    "bash", "docker", "kubernetes", "k8s", "vercel", "cloud", "aws", "azure", "gcp", "server", "backend",
    "frontend", "database", "sql", "sqli", "xss", "csrf", "ssrf", "idor", "bola", "rce", "lfi", "jwt",
    "auth", "oauth", "token", "secret", "password", "hash", "sha256", "md5", "cve", "cwe", "osv", "sbom",
    "sarif", "vex", "openvex", "cyclonedx", "sigma", "mitre", "att&ck", "siem", "soc", "dfir", "forensic",
    "forensics", "pcap", "pcapng", "wireshark", "tcpdump", "log", "har", "nginx", "apache", "burp", "zap",
    "semgrep", "trivy", "nmap", "shodan", "malware", "ransomware", "phishing", "botnet", "trojan", "hydra",
    "metasploit", "aircrack", "nikto", "gobuster", "sqlmap", "openssl", "ssh", "redloop", "arena", "shield",
    "eye", "gold", "gpt", "syntrix", "ghosttrace", "cors", "csp", "hsts", "cookie", "npm", "pypi", "cargo",
    "golang", "rust", "java", "c++", "package", "dependency", "git", "github", "workflow", "yaml", "json",
    "regex", "encryption", "cryptography", "ai", "llm", "claude", "gemini", "rag", "tool", "tools", "tech",
    "technology", "software", "network", "networking", "browser", "web", "appsec", "devsecops",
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
                "breadcrumb": t["breadcrumb"],
                "badge": t["category"],
                "summary": t["summary"],
                "actionView": t["view"],
                "actionSubMode": t["subMode"],
                "actionLabel": f"Open {t['title'].split('·')[0].strip()} →",
            }
        )
    for _, k in scored_kb[:4]:
        results.append(
            {
                "kind": "knowledge",
                "title": k["title"],
                "breadcrumb": k["breadcrumb"],
                "badge": k["category"],
                "summary": k["summary"],
                "actionView": k["recommendedView"],
                "actionSubMode": None,
                "actionLabel": f"Test in Red-{k['recommendedView'].title()} →" if k["recommendedView"] != "home" else "Start Page",
            }
        )
    return results


async def _search_wikipedia_tech(query: str) -> list[dict[str, Any]]:
    """Fetch real Wikipedia technical summaries for verified cyber/technology queries."""
    try:
        async with httpx.AsyncClient(timeout=4.5) as client:
            r = await client.get(
                "https://en.wikipedia.org/w/api.php",
                params={
                    "action": "query",
                    "list": "search",
                    "srsearch": query,
                    "format": "json",
                    "srlimit": 4,
                },
                headers={"User-Agent": "RedLoop-SecBrowser/2.0"},
            )
            if r.status_code != 200:
                return []
            hits = (r.json().get("query") or {}).get("search") or []
            out: list[dict[str, Any]] = []
            for h in hits[:3]:
                title = str(h.get("title") or "")
                snippet = html.unescape(re.sub(r"<[^>]+>", "", str(h.get("snippet") or ""))).strip()
                wiki_url = f"https://en.wikipedia.org/wiki/{title.replace(' ', '_')}"
                out.append(
                    {
                        "kind": "web_article",
                        "title": f"{title} — Wikipedia",
                        "breadcrumb": wiki_url,
                        "badge": "Encyclopedia · Tech Reference",
                        "summary": snippet + "..." if snippet else "Technical reference article.",
                        "url": wiki_url,
                    }
                )
            return out
    except Exception:
        return []


async def _search_github_topics(query: str) -> list[dict[str, Any]]:
    """Find top public GitHub repositories related to a tool/technology query."""
    try:
        async with httpx.AsyncClient(timeout=4.5) as client:
            r = await client.get(
                "https://api.github.com/search/repositories",
                params={"q": query, "sort": "stars", "per_page": 2},
                headers={"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-SecBrowser"},
            )
            if r.status_code != 200:
                return []
            items = r.json().get("items") or []
            out: list[dict[str, Any]] = []
            for repo in items[:2]:
                full_name = str(repo.get("full_name") or "")
                out.append(
                    {
                        "kind": "github",
                        "title": f"{full_name} · GitHub",
                        "breadcrumb": f"github.com/{full_name}",
                        "badge": f"{repo.get('language') or 'Open Source'} · ★ {repo.get('stargazers_count', 0)}",
                        "summary": str(repo.get("description") or "Open-source repository on GitHub."),
                        "url": str(repo.get("html_url") or f"https://github.com/{full_name}"),
                        "actionView": "shield",
                        "actionSubMode": "github",
                        "actionTarget": full_name,
                        "actionLabel": "Audit in Red-Shield →",
                    }
                )
            return out
    except Exception:
        return []


async def _search_duckduckgo_instant(query: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Query free public DuckDuckGo Instant Answer API (no API key required)."""
    try:
        async with httpx.AsyncClient(timeout=4.5) as client:
            r = await client.get(
                "https://api.duckduckgo.com/",
                params={"q": query, "format": "json", "no_html": 1, "skip_disambig": 1},
                headers={"User-Agent": "RedLoop-SecBrowser/2.0"},
            )
            if r.status_code != 200:
                return None, []
            d = r.json()
            out: list[dict[str, Any]] = []
            card: dict[str, Any] | None = None

            abstract = str(d.get("AbstractText") or "").strip()
            abs_url = str(d.get("AbstractURL") or "").strip()
            heading = str(d.get("Heading") or query).strip()
            if abstract and abs_url:
                card = {
                    "title": heading,
                    "subtitle": f"DuckDuckGo Instant · {d.get('AbstractSource') or 'Reference'}",
                    "facts": [{"label": "Overview", "value": abstract[:320]}],
                    "url": abs_url,
                }
                out.append(
                    {
                        "kind": "web_article",
                        "title": f"{heading} ({d.get('AbstractSource') or 'DuckDuckGo'})",
                        "breadcrumb": abs_url,
                        "badge": "DuckDuckGo Instant",
                        "summary": abstract[:260],
                        "url": abs_url,
                    }
                )

            for topic in (d.get("RelatedTopics") or [])[:4]:
                if isinstance(topic, dict) and topic.get("FirstURL") and topic.get("Text"):
                    furl = str(topic["FirstURL"])
                    txt = str(topic["Text"])
                    out.append(
                        {
                            "kind": "web_article",
                            "title": txt.split(" - ")[0][:80],
                            "breadcrumb": furl,
                            "badge": "DuckDuckGo Topic",
                            "summary": txt[:220],
                            "url": furl,
                        }
                    )
            return card, out
    except Exception:
        return None, []


async def _browse_url_reader(raw_url: str) -> dict[str, Any]:
    """Fetch a public URL safely (SSRF-guarded) and render a Privacy Reader + Recon page."""
    candidate = raw_url.strip()
    if not candidate.startswith(("http://", "https://")):
        candidate = f"https://{candidate}"
    validated = validate_public_url(candidate)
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
                    tls_info = f"{ssock.version()} ({issuer.get('organizationName') or issuer.get('commonName') or 'Verified CA'})"
        except Exception as exc:
            tls_info = f"TLS notice: {exc}"

    t0 = time.monotonic()
    async with httpx.AsyncClient(timeout=7.5, follow_redirects=True, max_redirects=5) as client:
        try:
            resp = await client.get(
                validated,
                headers={
                    "User-Agent": "Mozilla/5.0 (compatible; RedLoop-PrivacyReader/2.0)",
                    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                },
            )
        except Exception as exc:
            raise ValueError(f"Unable to reach {validated}: {exc}") from exc
    ms = round((time.monotonic() - t0) * 1000)

    final_url = validate_public_url(str(resp.url))
    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    sec_headers = [
        h for h in ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options")
        if h in hdrs
    ]

    xfo = hdrs.get("x-frame-options", "").lower()
    csp = hdrs.get("content-security-policy", "").lower()
    frame_blocked = bool(xfo in {"deny", "sameorigin"} or "frame-ancestors" in csp)

    ct = hdrs.get("content-type", "").lower()
    raw_body = resp.text[:160_000] if ("text" in ct or "json" in ct or "xml" in ct or "html" in ct) else ""

    title_m = re.search(r"<title[^>]*>(.*?)</title>", raw_body, re.I | re.S)
    page_title = html.unescape(re.sub(r"\s+", " ", title_m.group(1))).strip() if title_m else urlparse(final_url).netloc

    desc_m = re.search(r'<meta[^>]+(?:name|property)=["\'](?:description|og:description)["\'][^>]+content=["\']([^"\']+)["\']', raw_body, re.I)
    meta_desc = html.unescape(desc_m.group(1)).strip() if desc_m else ""

    bot_gated = bool(
        resp.status_code in {403, 429, 503}
        or re.search(r"(captcha|robot check|verify you are human|enable javascript and cookies)", raw_body, re.I)
    )

    clean_html = re.sub(r"<(script|style|noscript|svg)[^>]*>.*?</\1>", " ", raw_body, flags=re.I | re.S)
    headings = [
        html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m))).strip()
        for m in re.findall(r"<h[1-3][^>]*>(.*?)</h[1-3]>", clean_html, flags=re.I | re.S)
    ]
    headings = [h for h in headings if 2 <= len(h) <= 140][:10]

    paragraphs = [
        html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m))).strip()
        for m in re.findall(r"<(?:p|li)[^>]*>(.*?)</(?:p|li)>", clean_html, flags=re.I | re.S)
    ]
    paragraphs = [p for p in paragraphs if len(p) >= 24][:14]
    if not paragraphs and raw_body and "html" not in ct:
        paragraphs = [raw_body[:1600]]

    links: list[dict[str, str]] = []
    seen_links: set[str] = set()
    for href, label in re.findall(r'<a[^>]+href=["\']([^"\'#][^"\']*)["\'][^>]*>(.*?)</a>', clean_html, flags=re.I | re.S):
        joined = urljoin(final_url, href.strip())
        if joined.startswith(("http://", "https://")) and joined not in seen_links:
            lbl = html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", label))).strip() or joined
            seen_links.add(joined)
            links.append({"label": lbl[:70], "url": joined})
            if len(links) >= 16:
                break

    return {
        "url": final_url,
        "title": page_title,
        "description": meta_desc,
        "status": resp.status_code,
        "latencyMs": ms,
        "tls": tls_info,
        "server": hdrs.get("server") or "hidden",
        "securityHeaders": sec_headers,
        "frameAllowed": not frame_blocked,
        "botGated": bot_gated,
        "headings": headings,
        "paragraphs": paragraphs,
        "links": links,
    }


async def run_browser_search(raw_query: str) -> dict[str, Any]:
    q = (raw_query or "").strip()
    if not q:
        raise ValueError("Enter a cybersecurity tool, CVE, IPv4, GitHub repo, hash, or public https:// URL.")

    results: list[dict[str, Any]] = []
    knowledge_card: dict[str, Any] | None = None
    webpage: dict[str, Any] | None = None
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
            knowledge_card = {
                "title": f"{q} · Private / Loopback Network",
                "subtitle": "RFC1918 / Localhost Address",
                "facts": [
                    {"label": "Scope", "value": "Internal Only (Not Routed Publicly)"},
                    {"label": "Action", "value": "Use Red-Eye to inspect local logs containing this IP."},
                ],
                "actionView": "eye",
                "actionLabel": "Analyze Logs in Red-Eye →",
            }
        else:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.get(f"https://internetdb.shodan.io/{q}")
                if r.status_code == 200:
                    d = r.json()
                    ports = ", ".join(str(p) for p in (d.get("ports") or [])) or "none indexed"
                    hosts = ", ".join(d.get("hostnames") or []) or "none"
                    vulns = ", ".join(d.get("vulns") or []) or "none listed"
                    tags = ", ".join(d.get("tags") or []) or "none"
                    knowledge_card = {
                        "title": q,
                        "subtitle": "Shodan InternetDB · Live Host Intel",
                        "facts": [
                            {"label": "Hostnames", "value": hosts},
                            {"label": "Open Ports", "value": ports},
                            {"label": "Tags", "value": tags},
                            {"label": "Known CVEs", "value": vulns},
                        ],
                        "actionView": "eye",
                        "actionLabel": "Investigate in Red-Eye →",
                    }
                    results.append(
                        {
                            "kind": "intel_ip",
                            "title": f"Shodan InternetDB Host Report — {q}",
                            "breadcrumb": f"internetdb.shodan.io/{q}",
                            "badge": "Shodan Live",
                            "summary": f"Ports: {ports} | Hostnames: {hosts} | CVEs: {vulns}",
                            "url": f"https://www.shodan.io/host/{q}",
                            "actionView": "eye",
                            "actionLabel": "Open Red-Eye Forensics →",
                        }
                    )
                else:
                    results.append(
                        {
                            "kind": "intel_ip",
                            "title": f"IP Lookup · {q}",
                            "breadcrumb": f"internetdb.shodan.io/{q}",
                            "badge": f"HTTP {r.status_code}",
                            "summary": "No open ports or services currently indexed in Shodan InternetDB for this IPv4 address.",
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
                    sig = item.get("signature") or "Flagged Malware"
                    knowledge_card = {
                        "title": sig,
                        "subtitle": "MalwareBazaar · Confirmed Threat Hash",
                        "facts": [
                            {"label": "Hash", "value": f"{q[:22]}..."},
                            {"label": "File Type", "value": str(item.get("file_type") or "unknown")},
                            {"label": "Tags", "value": ", ".join(item.get("tags") or []) or "none"},
                        ],
                        "actionView": "eye",
                        "actionLabel": "Investigate in Red-Eye →",
                    }
                    results.append(
                        {
                            "kind": "intel_hash",
                            "title": f"MalwareBazaar Match — {sig}",
                            "breadcrumb": "bazaar.abuse.ch › sample",
                            "badge": "MALICIOUS",
                            "summary": f"Signature: {sig} | Type: {item.get('file_type')} | Reporter: {item.get('reporter')}",
                            "actionView": "eye",
                            "actionLabel": "Open Red-Eye Forensics →",
                        }
                    )
                else:
                    results.append(
                        {
                            "kind": "intel_hash",
                            "title": f"Hash Lookup · {q[:28]}...",
                            "breadcrumb": "mb-api.abuse.ch › get_info",
                            "badge": "Not Found in MalwareBazaar",
                            "summary": f"Query status: {j.get('query_status', 'hash_not_found')}. Hash not listed in Abuse.ch MalwareBazaar known-malware database.",
                            "actionView": "eye",
                            "actionLabel": "Analyze Logs in Red-Eye →",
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
                pkgs = [str((a.get("package") or {}).get("name") or "") for a in (v.get("affected") or [])[:4]]
                pkg_txt = ", ".join([p for p in pkgs if p]) or "see advisory"
                knowledge_card = {
                    "title": str(v.get("id") or vid),
                    "subtitle": "OSV.dev · Live Vulnerability Advisory",
                    "facts": [
                        {"label": "Aliases", "value": aliases},
                        {"label": "Affected", "value": pkg_txt},
                    ],
                    "actionView": "shield",
                    "actionSubMode": "dependencies",
                    "actionLabel": "Scan Manifest in Red-Shield →",
                }
                results.append(
                    {
                        "kind": "cve",
                        "title": f"{v.get('id')} — {v.get('summary') or 'Security Advisory'}",
                        "breadcrumb": f"osv.dev › vulnerability › {v.get('id')}",
                        "badge": "OSV.dev Live",
                        "summary": str(v.get("details") or v.get("summary") or "")[:260],
                        "url": f"https://osv.dev/vulnerability/{v.get('id')}",
                        "actionView": "shield",
                        "actionSubMode": "dependencies",
                        "actionLabel": "Check Dependencies in Red-Shield →",
                    }
                )
            else:
                results.append(
                    {
                        "kind": "cve",
                        "title": f"Advisory {vid} not indexed in OSV.dev",
                        "breadcrumb": f"osv.dev › {vid}",
                        "badge": f"HTTP {r.status_code}",
                        "summary": "Verify the CVE/GHSA identifier or upload a manifest inside Red-Shield Dependencies.",
                        "actionView": "shield",
                        "actionSubMode": "dependencies",
                        "actionLabel": "Open Red-Shield Dependencies →",
                    }
                )

    # 4. Direct GitHub Repository (owner/repo or github.com/owner/repo)
    elif (REPO_RE.match(q) and not q.startswith(("http://", "https://"))) or "github.com/" in q.lower():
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
                    knowledge_card = {
                        "title": str(repo.get("full_name") or slug),
                        "subtitle": f"GitHub Repository · ★ {repo.get('stargazers_count', 0)}",
                        "facts": [
                            {"label": "Language", "value": str(repo.get("language") or "mixed")},
                            {"label": "Branch", "value": str(repo.get("default_branch") or "main")},
                            {"label": "License", "value": str((repo.get("license") or {}).get("spdx_id") or "none")},
                        ],
                        "actionView": "shield",
                        "actionSubMode": "github",
                        "actionTarget": slug,
                        "actionLabel": "Audit Repo in Red-Shield →",
                    }
                    results.append(
                        {
                            "kind": "github",
                            "title": f"GitHub · {repo.get('full_name')}",
                            "breadcrumb": f"github.com/{slug}",
                            "badge": "GitHub Live",
                            "summary": str(repo.get("description") or "Public GitHub repository."),
                            "url": f"https://github.com/{slug}",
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
                            "breadcrumb": f"github.com/{slug}",
                            "badge": f"HTTP {r.status_code}",
                            "summary": "Could not load public metadata (private repo or rate-limited). Audit using a GitHub PAT inside Red-Shield.",
                            "actionView": "shield",
                            "actionSubMode": "github",
                            "actionTarget": slug,
                            "actionLabel": "Open Red-Shield GitHub Audit →",
                        }
                    )

    # 5. Direct URL / Domain / host:port Browsing -> Live Privacy Reader + Recon
    elif (
        q.startswith(("http://", "https://"))
        or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d{2,5})?(?:/.*)?", q)
        or re.fullmatch(r"[A-Za-z0-9.-]+:\d{2,5}(?:/.*)?", q)
    ):
        intent = "url_browse"
        webpage = await _browse_url_reader(q)

    # 6. Cyber Tools, DuckDuckGo Instant Answer & Technology Search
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
            ddg_card, ddg_hits = await _search_duckduckgo_instant(q)
            wiki_hits = await _search_wikipedia_tech(q)
            gh_hits = await _search_github_topics(q)
            results.extend(ddg_hits)
            results.extend(wiki_hits)
            results.extend(gh_hits)

            if ddg_card:
                knowledge_card = ddg_card
            elif results and results[0]["kind"] in {"knowledge", "tool", "web_article"}:
                first = results[0]
                knowledge_card = {
                    "title": first["title"].split("—")[0].strip(),
                    "subtitle": first["badge"],
                    "facts": [{"label": "Summary", "value": first["summary"]}],
                    "actionView": first.get("actionView") or "shield",
                    "actionSubMode": first.get("actionSubMode"),
                    "actionLabel": first.get("actionLabel") or "Open Tool →",
                }

    return {
        "query": q,
        "intent": intent,
        "scopeBlocked": scope_blocked,
        "scopeMessage": (
            "RedLoop Search strictly indexes Cybersecurity Tools, Vulnerabilities (CVEs), Threat Indicators (IPs / Hashes), Public Web Pages, GitHub Repositories, and Engineering Technologies."
            if scope_blocked
            else None
        ),
        "suggestions": ["wireshark", "1.1.1.1", "GHSA-29mw-wpgm-hmr9", "pallets/flask", "https://example.com", "SQL Injection"],
        "webpage": webpage,
        "knowledgeCard": knowledge_card,
        "results": results,
    }
