"""RedLoop Cyber Browser Search & Direct Navigation Engine (/api/search).

Supports:
- Direct URLs / bare domains (amazon.com, https://example.com): SSRF-validated
  then returns `redirectUrl` so the browser tab navigates straight to the site.
- Threat Indicators & Dev Targets: public IPv4 -> Shodan InternetDB,
  CVE/GHSA -> OSV.dev, MD5/SHA-256 -> MalwareBazaar, owner/repo -> GitHub API.
- Quick prefixes: `cve:...`, `ip:...`, `hash:...`, `gh:...`
- General & Cyber Web Search:
  1. Local SearXNG instance (`SEARXNG_URL`, unlimited private Docker search)
  2. Optional Tavily (`TAVILY_API_KEY`) or Keenable (`KEENABLE_API_KEY`)
  3. DuckDuckGo Instant Answer + Wikipedia + Wikidata official websites (P856) + GitHub
"""

from __future__ import annotations

import html
import ipaddress
import os
import re
from typing import Any

import httpx

from forensics import is_public_ip
from shield import validate_public_url

CVE_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|OSV-\d{4}-\d+)$", re.I)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HASH_RE = re.compile(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{64})$")
REPO_RE = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/.*)?$", re.I)

REDLOOP_TOOLS_INDEX: list[dict[str, Any]] = [
    {
        "title": "Detection Lab · Purple-Team Attack & Sigma Simulator",
        "breadcrumb": "redloop://arena",
        "category": "RedLoop Tool",
        "view": "arena",
        "subMode": None,
        "summary": "Runs an autonomous attacker against a sandboxed target (/t) while the defender writes Sigma YAML rules graded against 200 benign traffic logs.",
        "tags": ["detection lab", "arena", "purple team", "red team", "blue team", "sigma", "sqli", "sql injection", "path traversal", "brute force", "simulation"],
    },
    {
        "title": "AppSec Scanner · Code Audit (SAST & Secrets)",
        "breadcrumb": "redloop://shield/code",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "code",
        "summary": "Multi-file static code analyzer detecting leaked AWS/GitHub/AI/Slack secrets, PEM keys, SQL injection, eval(), SSRF, path traversal, JWT bypasses, and DOM XSS.",
        "tags": ["appsec", "scanner", "shield", "sast", "code audit", "secrets", "aws key", "sql injection", "xss", "ssrf", "jwt", "static analysis", "sarif"],
    },
    {
        "title": "AppSec Scanner · Dependency CVE Audit (OSV.dev)",
        "breadcrumb": "redloop://shield/dependencies",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "dependencies",
        "summary": "Scans package.json, package-lock.json, requirements.txt, go.mod, and Cargo.toml against live OSV.dev CVEs and exports CycloneDX 1.5 SBOM + OpenVEX.",
        "tags": ["dependencies", "osv", "cve", "sbom", "cyclonedx", "openvex", "npm", "pypi", "package.json", "requirements.txt", "supply chain"],
    },
    {
        "title": "AppSec Scanner · Live Probe (HTTP / TLS / Headers)",
        "breadcrumb": "redloop://shield/url",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "url",
        "summary": "Audits live HTTPS TLS certificates, HSTS, CSP, X-Frame-Options, cookie flags, CORS reflection, and exposed /.env or /.git/config paths.",
        "tags": ["live probe", "http", "https", "tls", "ssl", "headers", "csp", "hsts", "cors", "cookies", "dast"],
    },
    {
        "title": "AppSec Scanner · GitHub Posture & Actions CI Audit",
        "breadcrumb": "redloop://shield/github",
        "category": "RedLoop Tool",
        "view": "shield",
        "subMode": "github",
        "summary": "Audits public or private GitHub repos for posture gaps, risky .github/workflows YAML triggers, and dependency CVEs.",
        "tags": ["github", "actions", "workflow", "posture", "repo", "pat", "supply chain"],
    },
    {
        "title": "Forensics Lab · Logs, PCAP & Threat IOCs",
        "breadcrumb": "redloop://eye",
        "category": "RedLoop Tool",
        "view": "eye",
        "subMode": None,
        "summary": "Parses LOG, JSON, CSV, .REG, XML, .PCAP, and .PCAPNG files with SHA-256 chain of custody, 21 MITRE ATT&CK rules, Shodan InternetDB & MalwareBazaar IOCs.",
        "tags": ["forensics", "dfir", "eye", "pcap", "pcapng", "wireshark", "mitre", "shodan", "malwarebazaar", "abuseipdb", "timeline", "rag", "ioc", "anomaly"],
    },
    {
        "title": "Traffic Analyzer · Live Capture, Workflows & Access Matrix",
        "breadcrumb": "redloop://gold/url",
        "category": "RedLoop Tool",
        "view": "gold",
        "subMode": "url",
        "summary": "Captures live browser traffic, crawls public URLs or sanitizes HAR/Nginx traces, reconstructs workflows, builds Role × URL permission matrices, and scores trust boundaries.",
        "tags": ["traffic analyzer", "gold", "syntrix", "ghosttrace", "har", "nginx", "burp", "zap", "semgrep", "trivy", "idor", "rbac", "access control", "graph", "crawl"],
    },
    {
        "title": "Security Copilot · Cross-Module Findings Assistant",
        "breadcrumb": "redloop://gpt",
        "category": "RedLoop Tool",
        "view": "gpt",
        "subMode": None,
        "summary": "Reads findings from AppSec Scanner, Forensics Lab, and Traffic Analyzer to prioritize risks and explain remediation steps in plain English.",
        "tags": ["copilot", "assistant", "ai", "gpt", "explain", "remediation"],
    },
]

TECH_KB: list[dict[str, Any]] = [
    {
        "title": "SQL Injection (SQLi · CWE-89)",
        "breadcrumb": "owasp.org › vulnerabilities › sql-injection",
        "category": "Vulnerability Theory",
        "summary": "Occurs when untrusted input is concatenated directly into SQL queries. Mitigate with parameterized prepared statements instead of string concatenation.",
        "recommendedView": "arena",
        "recommendedLabel": "Test in Detection Lab →",
        "tags": ["sqli", "sql injection", "cwe-89", "database", "sqlite", "postgres", "mysql", "sqlmap"],
    },
    {
        "title": "Cross-Site Scripting (XSS · CWE-79)",
        "breadcrumb": "owasp.org › vulnerabilities › xss",
        "category": "Web Security",
        "summary": "Injecting untrusted scripts into browser pages. Prevent with contextual escaping, safe framework bindings, and strict Content-Security-Policy (CSP).",
        "recommendedView": "shield",
        "recommendedLabel": "Test in AppSec Scanner →",
        "tags": ["xss", "cross site scripting", "innerhtml", "csp", "dom", "cwe-79", "javascript"],
    },
    {
        "title": "Server-Side Request Forgery (SSRF · CWE-918)",
        "breadcrumb": "owasp.org › vulnerabilities › ssrf",
        "category": "Server Security",
        "summary": "Tricking servers into fetching internal resources (127.0.0.1, RFC1918 IPs, cloud metadata). Prevent via DNS resolution checks and strict URL allowlisting.",
        "recommendedView": "shield",
        "recommendedLabel": "Test in AppSec Scanner →",
        "tags": ["ssrf", "server side request forgery", "metadata", "169.254.169.254", "cwe-918", "localhost"],
    },
    {
        "title": "Broken Object Level Authorization / IDOR (OWASP API1)",
        "breadcrumb": "owasp.org › api-security › idor-bola",
        "category": "Access Control",
        "summary": "Failing to check resource ownership when an authenticated caller swaps an ID (e.g. /orders/1042) to read another user's private records.",
        "recommendedView": "gold",
        "recommendedLabel": "Inspect in Traffic Analyzer →",
        "tags": ["idor", "bola", "access control", "authorization", "owasp", "rbac", "privilege escalation"],
    },
    {
        "title": "MITRE ATT&CK Framework",
        "breadcrumb": "attack.mitre.org › matrices › enterprise",
        "category": "Threat Intelligence",
        "summary": "Global knowledge base mapping real adversary Tactics and Techniques (T1110 Brute Force, T1059 Command Execution, T1486 Impact). Used across Forensics Lab.",
        "recommendedView": "eye",
        "recommendedLabel": "Open Forensics Lab →",
        "tags": ["mitre", "att&ck", "attack", "tactics", "techniques", "t1110", "t1059"],
    },
    {
        "title": "Sigma Detection Rules (YAML)",
        "breadcrumb": "sigmahq.io › specification",
        "category": "Detection Engineering",
        "summary": "Open, generic YAML signature format allowing defenders to describe suspicious log patterns once and convert them to SIEM queries.",
        "recommendedView": "arena",
        "recommendedLabel": "Test in Detection Lab →",
        "tags": ["sigma", "yaml", "siem", "soc", "detection", "splunk", "elastic"],
    },
    {
        "title": "Cross-Site Request Forgery (CSRF · CWE-352)",
        "breadcrumb": "owasp.org › attacks › csrf",
        "category": "Web Security",
        "summary": "Tricks an authenticated browser into issuing unwanted state-changing requests. Prevent with SameSite=Lax/Strict cookies and anti-CSRF tokens.",
        "recommendedView": "gold",
        "recommendedLabel": "Inspect in Traffic Analyzer →",
        "tags": ["csrf", "xsrf", "samesite", "cookie", "cwe-352", "session"],
    },
    {
        "title": "JSON Web Token (JWT) Security (CWE-347)",
        "breadcrumb": "owasp.org › api-security › jwt",
        "category": "Auth & Cryptography",
        "summary": "Weak secrets, alg=none acceptance, or missing signature verification allow attackers to forge tokens. Always verify signatures and enforce allowed algorithms.",
        "recommendedView": "shield",
        "recommendedLabel": "Audit in AppSec Scanner →",
        "tags": ["jwt", "json web token", "bearer", "oauth", "oidc", "cwe-347", "auth"],
    },
    {
        "title": "OS Command Injection (CWE-78)",
        "breadcrumb": "owasp.org › attacks › command-injection",
        "category": "Code Security",
        "summary": "Passing unsanitized user input to shell interpreters (exec, system, shell=True). Mitigate by using parameterized subprocess argument arrays without a shell.",
        "recommendedView": "shield",
        "recommendedLabel": "Scan Code in AppSec Scanner →",
        "tags": ["command injection", "rce", "shell", "subprocess", "eval", "cwe-78"],
    },
    {
        "title": "Path Traversal / Directory Traversal (CWE-22)",
        "breadcrumb": "owasp.org › attacks › path-traversal",
        "category": "Server Security",
        "summary": "Using ../ sequences to read arbitrary files outside the web root. Prevent by canonicalizing paths and checking they remain inside the allowed base directory.",
        "recommendedView": "arena",
        "recommendedLabel": "Simulate in Detection Lab →",
        "tags": ["path traversal", "lfi", "directory traversal", "etc/passwd", "cwe-22"],
    },
    {
        "title": "CORS Misconfiguration (CWE-942)",
        "breadcrumb": "portswigger.net › web-security › cors",
        "category": "Browser Security",
        "summary": "Reflecting arbitrary Origin headers alongside Access-Control-Allow-Credentials: true allows malicious sites to read authenticated API responses.",
        "recommendedView": "shield",
        "recommendedLabel": "Probe Headers in AppSec Scanner →",
        "tags": ["cors", "access-control-allow-origin", "origin", "credentials", "cwe-942"],
    },
    {
        "title": "HTTP Security Headers (HSTS, CSP, X-Frame-Options)",
        "breadcrumb": "owasp.org › secure-headers",
        "category": "Browser Defense",
        "summary": "Strict-Transport-Security enforces HTTPS, Content-Security-Policy restricts scripts/frames, and X-Content-Type-Options prevents MIME sniffing.",
        "recommendedView": "shield",
        "recommendedLabel": "Probe Site in AppSec Scanner →",
        "tags": ["hsts", "csp", "headers", "x-frame-options", "clickjacking", "tls", "https"],
    },
]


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

    for item in REDLOOP_TOOLS_INDEX:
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
    for _, t in scored_tools[:3]:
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
    for _, k in scored_kb[:3]:
        results.append(
            {
                "kind": "knowledge",
                "title": k["title"],
                "breadcrumb": k["breadcrumb"],
                "badge": k["category"],
                "summary": k["summary"],
                "actionView": k["recommendedView"],
                "actionSubMode": None,
                "actionLabel": k["recommendedLabel"],
            }
        )
    return results


def _pick_best_official_url(urls: list[str]) -> str | None:
    if not urls:
        return None
    scored = sorted(
        urls,
        key=lambda u: (
            0 if u.startswith("https://") else 1,
            0 if ".com" in u or ".org" in u else 1,
            len(u),
        ),
    )
    return scored[0]


async def _search_searxng(client: httpx.AsyncClient, query: str, seen_urls: set[str]) -> list[dict[str, Any]]:
    """Query local Docker SearXNG instance if available."""
    base = (os.environ.get("SEARXNG_URL") or "").strip().rstrip("/")
    candidates = [base] if base else ["http://searxng:8080", "http://127.0.0.1:8888"]
    for url_base in candidates:
        try:
            r = await client.get(
                f"{url_base}/search",
                params={"q": query, "format": "json", "language": "en"},
                headers={"User-Agent": "RedLoop-SecBrowser/2.0"},
                timeout=3.5,
            )
            if r.status_code != 200:
                continue
            payload = r.json()
            out: list[dict[str, Any]] = []
            for row in (payload.get("results") or [])[:8]:
                href = str(row.get("url") or "").strip()
                if not href.startswith(("http://", "https://")) or href in seen_urls:
                    continue
                seen_urls.add(href)
                title = str(row.get("title") or href).strip()
                snippet = str(row.get("content") or "Web search result.").strip()
                out.append(
                    {
                        "kind": "web_article",
                        "title": title,
                        "breadcrumb": href,
                        "badge": "Web",
                        "summary": snippet[:280],
                        "url": href,
                    }
                )
            if out:
                return out
        except Exception:
            continue
    return []


async def _search_tavily_or_keenable(
    client: httpx.AsyncClient, query: str, seen_urls: set[str]
) -> list[dict[str, Any]]:
    """Optional free-tier API search providers (Tavily or Keenable)."""
    out: list[dict[str, Any]] = []
    tavily_key = (os.environ.get("TAVILY_API_KEY") or "").strip()
    if tavily_key:
        try:
            r = await client.post(
                "https://api.tavily.com/search",
                json={
                    "api_key": tavily_key,
                    "query": query,
                    "search_depth": "basic",
                    "max_results": 6,
                },
                timeout=5.0,
            )
            if r.status_code == 200:
                for row in (r.json().get("results") or [])[:6]:
                    href = str(row.get("url") or "").strip()
                    if not href.startswith(("http://", "https://")) or href in seen_urls:
                        continue
                    seen_urls.add(href)
                    out.append(
                        {
                            "kind": "web_article",
                            "title": str(row.get("title") or href),
                            "breadcrumb": href,
                            "badge": "Web",
                            "summary": str(row.get("content") or "")[:280],
                            "url": href,
                        }
                    )
                if out:
                    return out
        except Exception:
            pass

    keenable_key = (os.environ.get("KEENABLE_API_KEY") or "").strip()
    if keenable_key:
        try:
            r = await client.get(
                "https://api.keenable.ai/v1/search",
                params={"q": query, "limit": 6},
                headers={"Authorization": f"Bearer {keenable_key}"},
                timeout=5.0,
            )
            if r.status_code == 200:
                rows = r.json().get("results") or r.json().get("data") or []
                for row in rows[:6]:
                    href = str(row.get("url") or row.get("link") or "").strip()
                    if not href.startswith(("http://", "https://")) or href in seen_urls:
                        continue
                    seen_urls.add(href)
                    out.append(
                        {
                            "kind": "web_article",
                            "title": str(row.get("title") or href),
                            "breadcrumb": href,
                            "badge": "Web",
                            "summary": str(row.get("snippet") or row.get("description") or "")[:280],
                            "url": href,
                        }
                    )
        except Exception:
            pass
    return out


async def _search_web_and_official_sites(query: str) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Combine SearXNG / Tavily / Keenable + DuckDuckGo Instant Answer + Wikipedia + Wikidata P856."""
    results: list[dict[str, Any]] = []
    card: dict[str, Any] | None = None
    seen_urls: set[str] = set()

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            # 1. Local Docker SearXNG (unlimited) or Tavily/Keenable
            searx_hits = await _search_searxng(client, query, seen_urls)
            if searx_hits:
                results.extend(searx_hits)
            else:
                api_hits = await _search_tavily_or_keenable(client, query, seen_urls)
                results.extend(api_hits)

            # 2. Wikipedia + Wikidata official website (P856) + DuckDuckGo Instant Answer
            wiki_resp = await client.get(
                "https://en.wikipedia.org/w/api.php",
                params={"action": "query", "list": "search", "srsearch": query, "format": "json", "srlimit": 4},
                headers={"User-Agent": "RedLoop-SecBrowser/2.0"},
            )
            wiki_titles: list[str] = []
            wiki_rows: list[dict[str, str]] = []
            if wiki_resp.status_code == 200:
                for h in (wiki_resp.json().get("query") or {}).get("search") or []:
                    t = str(h.get("title") or "")
                    if t:
                        wiki_titles.append(t)
                        snippet = html.unescape(re.sub(r"<[^>]+>", "", str(h.get("snippet") or ""))).strip()
                        wiki_rows.append(
                            {
                                "title": t,
                                "snippet": snippet,
                                "wikiUrl": f"https://en.wikipedia.org/wiki/{t.replace(' ', '_')}",
                            }
                        )

            if wiki_titles:
                wd_resp = await client.get(
                    "https://www.wikidata.org/w/api.php",
                    params={
                        "action": "wbgetentities",
                        "sites": "enwiki",
                        "titles": "|".join(wiki_titles[:3]),
                        "props": "claims|descriptions",
                        "languages": "en",
                        "format": "json",
                    },
                    headers={"User-Agent": "RedLoop-SecBrowser/2.0"},
                )
                if wd_resp.status_code == 200:
                    entities = (wd_resp.json().get("entities") or {}).values()
                    for ent in entities:
                        claims = ent.get("claims") or {}
                        p856 = [
                            str((c.get("mainsnak") or {}).get("datavalue", {}).get("value") or "")
                            for c in (claims.get("P856") or [])
                            if isinstance((c.get("mainsnak") or {}).get("datavalue"), dict)
                        ]
                        best_url = _pick_best_official_url([u for u in p856 if u.startswith("http")])
                        if best_url and best_url not in seen_urls:
                            seen_urls.add(best_url)
                            desc_en = str(((ent.get("descriptions") or {}).get("en") or {}).get("value") or "Official Website")
                            results.append(
                                {
                                    "kind": "web_official",
                                    "title": f"{best_url.replace('https://', '').replace('http://', '').rstrip('/')} — Official Site",
                                    "breadcrumb": best_url,
                                    "badge": "Official Website",
                                    "summary": f"{desc_en}. Click to open {best_url}.",
                                    "url": best_url,
                                }
                            )
                            if not card:
                                card = {
                                    "title": query.strip().title(),
                                    "subtitle": desc_en,
                                    "facts": [{"label": "Official Site", "value": best_url}],
                                    "url": best_url,
                                }

            ddg_resp = await client.get(
                "https://api.duckduckgo.com/",
                params={"q": query, "format": "json", "no_html": 1, "skip_disambig": 1},
                headers={"User-Agent": "RedLoop-SecBrowser/2.0"},
            )
            if ddg_resp.status_code == 200:
                d = ddg_resp.json()
                abstract = str(d.get("AbstractText") or "").strip()
                abs_url = str(d.get("AbstractURL") or "").strip()
                heading = str(d.get("Heading") or query).strip()
                if abstract and abs_url and abs_url not in seen_urls:
                    seen_urls.add(abs_url)
                    if card:
                        card["facts"].append({"label": "Overview", "value": abstract[:280]})
                    else:
                        card = {
                            "title": heading,
                            "subtitle": str(d.get('AbstractSource') or 'Reference'),
                            "facts": [{"label": "Overview", "value": abstract[:300]}],
                            "url": abs_url,
                        }
                    results.append(
                        {
                            "kind": "web_article",
                            "title": f"{heading} ({d.get('AbstractSource') or 'Reference'})",
                            "breadcrumb": abs_url,
                            "badge": "Reference",
                            "summary": abstract[:240],
                            "url": abs_url,
                        }
                    )

            for wr in wiki_rows[:3]:
                if wr["wikiUrl"] not in seen_urls:
                    seen_urls.add(wr["wikiUrl"])
                    results.append(
                        {
                            "kind": "web_article",
                            "title": f"{wr['title']} — Wikipedia",
                            "breadcrumb": wr["wikiUrl"],
                            "badge": "Wikipedia",
                            "summary": f"{wr['snippet']}..." if wr["snippet"] else "Reference article.",
                            "url": wr["wikiUrl"],
                        }
                    )
    except Exception:
        pass
    return card, results


async def _search_github_topics(query: str) -> list[dict[str, Any]]:
    try:
        async with httpx.AsyncClient(timeout=4.0) as client:
            r = await client.get(
                "https://api.github.com/search/repositories",
                params={"q": query, "sort": "stars", "per_page": 2},
                headers={"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-SecBrowser"},
            )
            if r.status_code != 200:
                return []
            out: list[dict[str, Any]] = []
            for repo in (r.json().get("items") or [])[:2]:
                full_name = str(repo.get("full_name") or "")
                html_url = str(repo.get("html_url") or f"https://github.com/{full_name}")
                out.append(
                    {
                        "kind": "github",
                        "title": f"{full_name} · GitHub",
                        "breadcrumb": f"github.com/{full_name}",
                        "badge": f"{repo.get('language') or 'Open Source'} · ★ {repo.get('stargazers_count', 0)}",
                        "summary": str(repo.get("description") or "Open-source repository on GitHub."),
                        "url": html_url,
                        "actionView": "shield",
                        "actionSubMode": "github",
                        "actionTarget": full_name,
                        "actionLabel": "Audit in AppSec Scanner →",
                    }
                )
            return out
    except Exception:
        return []


async def run_browser_search(raw_query: str) -> dict[str, Any]:
    q = (raw_query or "").strip()
    if not q:
        raise ValueError("Enter a website, search query, CVE, IPv4, GitHub repo, or hash.")

    # Optional quick prefix shortcuts (cve:, ip:, hash:, gh:)
    for prefix in ("cve:", "ip:", "hash:", "gh:"):
        if q.lower().startswith(prefix):
            q = q[len(prefix):].strip()
            break

    results: list[dict[str, Any]] = []
    knowledge_card: dict[str, Any] | None = None
    redirect_url: str | None = None
    intent = "web_search"

    # 1. Direct URL / Domain / host:port -> Validate SSRF safety & return direct redirectUrl
    if (
        q.startswith(("http://", "https://"))
        or re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?::\d{2,5})?(?:/.*)?", q)
        or re.fullmatch(r"[A-Za-z0-9.-]+:\d{2,5}(?:/.*)?", q)
    ) and "github.com/" not in q.lower():
        intent = "direct_redirect"
        candidate = q if q.startswith(("http://", "https://")) else f"https://{q}"
        redirect_url = validate_public_url(candidate)

    # 2. Public IPv4 Address -> Live Shodan InternetDB
    elif IPV4_RE.match(q):
        intent = "ip_intel"
        try:
            ipaddress.ip_address(q)
        except ValueError as exc:
            raise ValueError(f"Invalid IPv4 address: {q}") from exc

        if not is_public_ip(q):
            knowledge_card = {
                "title": f"{q} · Private / Loopback Network",
                "subtitle": "RFC1918 / Localhost Address",
                "facts": [{"label": "Scope", "value": "Internal Only (Not Routed Publicly)"}],
                "actionView": "eye",
                "actionLabel": "Analyze Logs in Forensics Lab →",
            }
        else:
            async with httpx.AsyncClient(timeout=5.0) as client:
                r = await client.get(f"https://internetdb.shodan.io/{q}")
                if r.status_code == 200:
                    d = r.json()
                    ports = ", ".join(str(p) for p in (d.get("ports") or [])) or "none indexed"
                    hosts = ", ".join(d.get("hostnames") or []) or "none"
                    vulns = ", ".join(d.get("vulns") or []) or "none listed"
                    knowledge_card = {
                        "title": q,
                        "subtitle": "Shodan InternetDB · Live Host Intel",
                        "facts": [
                            {"label": "Hostnames", "value": hosts},
                            {"label": "Open Ports", "value": ports},
                            {"label": "Known CVEs", "value": vulns},
                        ],
                        "url": f"https://www.shodan.io/host/{q}",
                        "actionView": "eye",
                        "actionLabel": "Investigate in Forensics Lab →",
                    }
                    results.append(
                        {
                            "kind": "intel_ip",
                            "title": f"Shodan Host Report — {q}",
                            "breadcrumb": f"shodan.io/host/{q}",
                            "badge": "Shodan Live",
                            "summary": f"Ports: {ports} | Hostnames: {hosts} | CVEs: {vulns}",
                            "url": f"https://www.shodan.io/host/{q}",
                            "actionView": "eye",
                            "actionLabel": "Open Forensics Lab →",
                        }
                    )

    # 3. Malware Hash -> Live MalwareBazaar
    elif HASH_RE.match(q):
        intent = "hash_intel"
        async with httpx.AsyncClient(timeout=6.0) as client:
            r = await client.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": q})
            if r.status_code == 200:
                j = r.json()
                if j.get("query_status") == "ok" and j.get("data"):
                    item = j["data"][0]
                    sig = item.get("signature") or "Flagged Malware"
                    results.append(
                        {
                            "kind": "intel_hash",
                            "title": f"MalwareBazaar Match — {sig}",
                            "breadcrumb": f"bazaar.abuse.ch/browse.php?search=sha256:{q}",
                            "badge": "MALICIOUS",
                            "summary": f"Signature: {sig} | Type: {item.get('file_type')} | Reporter: {item.get('reporter')}",
                            "url": f"https://bazaar.abuse.ch/browse.php?search={q}",
                            "actionView": "eye",
                            "actionLabel": "Open Forensics Lab →",
                        }
                    )
                else:
                    results.append(
                        {
                            "kind": "intel_hash",
                            "title": f"Hash Lookup · {q[:28]}...",
                            "breadcrumb": "bazaar.abuse.ch",
                            "badge": "Not Found",
                            "summary": f"Query status: {j.get('query_status', 'hash_not_found')}. Not present in MalwareBazaar.",
                            "actionView": "eye",
                            "actionLabel": "Analyze in Forensics Lab →",
                        }
                    )

    # 4. CVE / GHSA / OSV ID -> Live OSV.dev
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
                    "subtitle": "OSV.dev · Security Advisory",
                    "facts": [
                        {"label": "Aliases", "value": aliases},
                        {"label": "Affected", "value": pkg_txt},
                    ],
                    "url": f"https://osv.dev/vulnerability/{v.get('id')}",
                    "actionView": "shield",
                    "actionSubMode": "dependencies",
                    "actionLabel": "Scan Manifest in AppSec Scanner →",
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
                        "actionLabel": "Check Dependencies in AppSec Scanner →",
                    }
                )

    # 5. GitHub Repository
    elif (REPO_RE.match(q) and not q.startswith(("http://", "https://"))) or "github.com/" in q.lower():
        m = REPO_RE.match(q)
        if m:
            intent = "github_repo"
            slug = m.group(1)
            gh_url = f"https://github.com/{slug}"
            if q.lower().startswith(("http://", "https://")):
                redirect_url = validate_public_url(q)
            else:
                async with httpx.AsyncClient(timeout=6.0) as client:
                    r = await client.get(
                        f"https://api.github.com/repos/{slug}",
                        headers={"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-SecBrowser"},
                    )
                    desc = r.json().get("description") if r.status_code == 200 else "GitHub repository."
                    stars = r.json().get("stargazers_count", 0) if r.status_code == 200 else 0
                    results.append(
                        {
                            "kind": "github",
                            "title": f"GitHub · {slug}",
                            "breadcrumb": f"github.com/{slug}",
                            "badge": f"★ {stars}" if stars else "GitHub",
                            "summary": str(desc or "Public GitHub repository."),
                            "url": gh_url,
                            "actionView": "shield",
                            "actionSubMode": "github",
                            "actionTarget": slug,
                            "actionLabel": f"Audit {slug} in AppSec Scanner →",
                        }
                    )

    # 6. General & Cyber Web Search -> SearXNG/Tavily + Official Sites + DuckDuckGo + Wikipedia + RedLoop + GitHub
    else:
        local_matches = _match_local_kb(q)
        web_card, web_hits = await _search_web_and_official_sites(q)
        gh_hits = await _search_github_topics(q)

        official = [x for x in web_hits if x["kind"] == "web_official"]
        articles = [x for x in web_hits if x["kind"] != "web_official"]
        results.extend(official)
        results.extend(local_matches)
        results.extend(articles)
        results.extend(gh_hits)
        knowledge_card = web_card

    return {
        "query": q,
        "intent": intent,
        "redirectUrl": redirect_url,
        "scopeBlocked": False,
        "knowledgeCard": knowledge_card,
        "results": results,
    }
