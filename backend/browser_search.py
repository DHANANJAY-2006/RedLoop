"""RedLoop Cyber Browser Search & Direct Navigation Engine (/api/search).

Zero-Docker, zero-API-key, unlimited search engine built for the RedLoop desktop browser:
- Direct URLs / bare domains (amazon.in, https://example.com): SSRF-validated
  then returns `redirectUrl` so the browser tab navigates straight to the site.
- Threat Indicators & Dev Targets: public IPv4 -> Shodan InternetDB,
  CVE/GHSA -> OSV.dev, MD5/SHA-256 -> MalwareBazaar, owner/repo -> GitHub API.
- Quick prefixes: `cve:...`, `ip:...`, `hash:...`, `gh:...`
- General & Cyber Web Search (all parallel, zero keys, zero credits):
  1. Direct Web Search (clean URLs, titles, snippets)
  2. Wikipedia + Wikidata official websites (P856) + Instant Reference
  3. StackOverflow & Hacker News tech/security discussions + GitHub Repositories
"""

from __future__ import annotations

import asyncio
import base64
import html
import ipaddress
import re
from typing import Any
from urllib.parse import parse_qs, urlparse

import httpx

from forensics import is_public_ip
from shield import validate_public_url

CVE_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|OSV-\d{4}-\d+)$", re.I)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
HASH_RE = re.compile(r"^([a-fA-F0-9]{32}|[a-fA-F0-9]{64})$")
REPO_RE = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git|/.*)?$", re.I)

NON_DOMAIN_EXTS = {
    "py", "js", "ts", "tsx", "jsx", "json", "yaml", "yml", "md", "txt",
    "csv", "log", "pdf", "png", "jpg", "jpeg", "gif", "svg", "css", "html",
    "xml", "env", "lock", "toml", "ini", "sh", "bat", "ps1", "exe", "dmg",
}

ADULT_INTENT_RE = re.compile(
    r"\b(?:porn|pornhub|xvideos|xnxx|xhamster|redtube|youporn|chaturbate|"
    r"spankbang|stripchat|livejasmin|brazzers|onlyfans|hentai|rule34|nsfw|"
    r"xxx|erotica|sex\s+videos?|adult\s+sites?|camgirl|nude\s+videos?)\b",
    re.I,
)

ADULT_DOMAIN_RE = re.compile(
    r"(?:pornhub|xvideos|xnxx|xhamster|redtube|youporn|tube8|xtube|"
    r"chaturbate|spankbang|stripchat|livejasmin|bongacams|cam4|myfreecams|"
    r"brazzers|bangbros|naughtyamerica|onlyfans|fansly|hentai|nhentai|"
    r"rule34|e621|fapello|eporner|hqporner|txxx|upornia|motherless|xnnx|"
    r"(?:^|[./])xxx(?:[./]|$))",
    re.I,
)

STOPWORDS = {
    "the", "a", "an", "and", "or", "in", "on", "at", "to", "for", "of",
    "with", "by", "is", "are", "was", "were", "what", "how", "why", "when",
    "where", "who", "which", "best", "top", "from", "into", "about",
}

TECH_INTENT_RE = re.compile(
    r"\b(?:api|auth|bash|bug|cli|code|cve|css|db|dev|docker|error|exploit|"
    r"fastapi|git|github|golang|hack|html|http|java|javascript|json|jwt|"
    r"kali|kernel|kubernetes|linux|malware|mitre|nextjs|node|npm|oauth|"
    r"osint|owasp|pentest|pip|postgres|python|react|rust|sast|sdk|security|"
    r"shell|sigma|sql|sqli|ssh|ssrf|tls|typescript|ubuntu|vulnerability|"
    r"webpack|windows|xss|yaml)\b",
    re.I,
)

WEB_UA = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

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
    {
        "title": "Web Inspector · HTTP History, Site Map & Repeater",
        "breadcrumb": "redloop://inspector/history",
        "category": "RedLoop Tool",
        "view": "inspector",
        "subMode": "history",
        "summary": "Inspect live HTTP request/response history, browse Target Site Map trees, replay requests in Repeater, transform data in Decoder, diff payloads in Comparer, and test token entropy.",
        "tags": ["inspector", "proxy", "http history", "site map", "repeater", "decoder", "comparer", "sequencer", "entropy", "burp", "web proxy"],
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


def _unwrap_redirect_url(raw_href: str) -> str:
    """Decode indirect tracking query params into direct target HTTPS/HTTP URLs."""
    href = html.unescape(raw_href).strip()
    if href.startswith("//"):
        href = f"https:{href}"
    if "bing.com/ck/a" in href:
        u_param = (parse_qs(urlparse(href).query).get("u") or [""])[0]
        if u_param.startswith("a1") and len(u_param) > 2:
            b64 = u_param[2:]
            b64 += "=" * (-len(b64) % 4)
            try:
                decoded = base64.urlsafe_b64decode(b64).decode("utf-8", errors="ignore")
                if decoded.startswith(("http://", "https://")):
                    return decoded
            except Exception:
                pass
    if "duckduckgo.com/l/" in href:
        uddg = (parse_qs(urlparse(href).query).get("uddg") or [""])[0]
        if uddg.startswith(("http://", "https://")):
            return uddg
    return href


def _query_tokens(query: str) -> list[str]:
    raw_toks = [t for t in re.split(r"[^a-z0-9]+", query.lower()) if len(t) >= 2]
    meaningful = [t for t in raw_toks if t not in STOPWORDS]
    return meaningful or raw_toks


def _is_adult_content(url: str, title: str, summary: str) -> bool:
    try:
        host = urlparse(url).netloc.lower()
    except Exception:
        host = ""
    if ADULT_DOMAIN_RE.search(host) or ADULT_DOMAIN_RE.search(url):
        return True
    combined = f"{title} {summary}"
    return bool(ADULT_INTENT_RE.search(combined))


def _score_web_relevance(query: str, tokens: list[str], title: str, url: str, summary: str) -> int:
    ql = query.lower().strip()
    t_low = title.lower()
    u_low = url.lower()
    s_low = summary.lower()
    try:
        host = urlparse(url).netloc.lower()
    except Exception:
        host = ""

    score = 0
    if len(ql) >= 3:
        if ql in t_low:
            score += 12
        if ql.replace(" ", "") in host:
            score += 10
        elif ql in s_low:
            score += 5

    matched_tokens = 0
    for tok in tokens:
        in_title = tok in t_low
        in_host = tok in host or tok in u_low
        in_sum = tok in s_low
        if in_title or in_host or in_sum:
            matched_tokens += 1
        if in_title:
            score += 5
        if in_host:
            score += 4
        if in_sum:
            score += 2

    # Penalize results with zero token overlap completely so unrelated SEO/spam fallback is dropped
    if tokens and matched_tokens == 0:
        return 0
    if tokens and matched_tokens == len(tokens):
        score += 6
    return score


async def _fetch_bing_results(
    client: httpx.AsyncClient, query: str, safe_mode: bool
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        r = await client.get(
            "https://www.bing.com/search",
            params={"q": query, "count": 12, "adlt": "strict" if safe_mode else "off"},
            headers={
                "User-Agent": WEB_UA,
                "Accept-Language": "en-US,en;q=0.9",
                "Cookie": f"SRCHHPGUSR=ADLT={'STRICT' if safe_mode else 'OFF'}",
            },
            follow_redirects=True,
            timeout=5.5,
        )
        if r.status_code != 200:
            return []
        blocks = re.findall(r'<li class="b_algo"[^>]*>(.*?)</li>', r.text, re.S)
        for block in blocks[:10]:
            link_m = re.search(
                r'<h2[^>]*>.*?<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
                block,
                re.S,
            )
            if not link_m:
                continue
            target_url = _unwrap_redirect_url(link_m.group(1))
            if not target_url.startswith(("http://", "https://")) or "bing.com/ck/a" in target_url:
                continue
            title = html.unescape(re.sub(r"<[^>]+>", "", link_m.group(2))).strip()
            snip_m = re.search(r"<p[^>]*>(.*?)</p>", block, re.S)
            snippet = (
                html.unescape(re.sub(r"<[^>]+>", "", snip_m.group(1))).strip()
                if snip_m
                else "Web search result."
            )
            if title:
                out.append(
                    {
                        "kind": "web_article",
                        "title": title,
                        "breadcrumb": target_url,
                        "badge": "Web",
                        "summary": snippet[:280],
                        "url": target_url,
                    }
                )
    except Exception:
        pass
    return out


async def _fetch_ddg_html_results(
    client: httpx.AsyncClient, query: str, safe_mode: bool
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    try:
        r = await client.get(
            "https://html.duckduckgo.com/html/",
            params={"q": query, "kp": "1" if safe_mode else "-2"},
            headers={"User-Agent": WEB_UA, "Accept-Language": "en-US,en;q=0.9"},
            follow_redirects=True,
            timeout=5.5,
        )
        if r.status_code != 200:
            return []
        links = re.findall(
            r'<a[^>]+class="[^"]*result__a[^"]*"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
            r.text,
            re.S,
        )
        snippets = re.findall(
            r'<a[^>]+class="[^"]*result__snippet[^"]*"[^>]*>(.*?)</a>',
            r.text,
            re.S,
        )
        for idx, (raw_href, raw_title) in enumerate(links[:10]):
            target_url = _unwrap_redirect_url(raw_href)
            if not target_url.startswith(("http://", "https://")):
                continue
            title = html.unescape(re.sub(r"<[^>]+>", "", raw_title)).strip()
            snip = (
                html.unescape(re.sub(r"<[^>]+>", "", snippets[idx])).strip()
                if idx < len(snippets)
                else "Web search result."
            )
            if title:
                out.append(
                    {
                        "kind": "web_article",
                        "title": title,
                        "breadcrumb": target_url,
                        "badge": "Web",
                        "summary": snip[:280],
                        "url": target_url,
                    }
                )
    except Exception:
        pass
    return out


async def _search_public_web(
    client: httpx.AsyncClient, query: str, *, allow_adult: bool = False
) -> list[dict[str, Any]]:
    """Multi-source zero-key web search with SafeSearch and relevance filtering."""
    safe_mode = not allow_adult
    bing_hits, ddg_hits = await asyncio.gather(
        _fetch_bing_results(client, query, safe_mode),
        _fetch_ddg_html_results(client, query, safe_mode),
    )

    tokens = _query_tokens(query)
    scored: list[tuple[int, dict[str, Any]]] = []
    seen: set[str] = set()
    for item in [*ddg_hits, *bing_hits]:
        url = str(item.get("url") or "")
        norm = url.rstrip("/").lower()
        if not norm or norm in seen:
            continue
        seen.add(norm)

        title = str(item.get("title") or "")
        summary = str(item.get("summary") or "")
        if not allow_adult and _is_adult_content(url, title, summary):
            continue

        rel = _score_web_relevance(query, tokens, title, url, summary)
        if rel <= 0:
            continue
        scored.append((rel, item))

    scored.sort(key=lambda pair: -pair[0])
    return [item for _, item in scored[:12]]


async def _search_wiki_and_instant(
    client: httpx.AsyncClient, query: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Fetch Wikipedia articles, Wikidata official websites (P856), and Instant Answer cards."""
    results: list[dict[str, Any]] = []
    card: dict[str, Any] | None = None
    seen_urls: set[str] = set()

    try:
        wiki_resp, ddg_resp = await asyncio.gather(
            client.get(
                "https://en.wikipedia.org/w/api.php",
                params={"action": "query", "list": "search", "srsearch": query, "format": "json", "srlimit": 3},
                headers={"User-Agent": "RedLoop-Browser/2.0"},
            ),
            client.get(
                "https://api.duckduckgo.com/",
                params={"q": query, "format": "json", "no_html": 1, "skip_disambig": 1},
                headers={"User-Agent": "RedLoop-Browser/2.0"},
            ),
            return_exceptions=True,
        )

        wiki_titles: list[str] = []
        wiki_rows: list[dict[str, str]] = []
        if isinstance(wiki_resp, httpx.Response) and wiki_resp.status_code == 200:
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
                headers={"User-Agent": "RedLoop-Browser/2.0"},
            )
            if wd_resp.status_code == 200:
                for ent in (wd_resp.json().get("entities") or {}).values():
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

        if isinstance(ddg_resp, httpx.Response) and ddg_resp.status_code == 200:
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
                        "subtitle": str(d.get("AbstractSource") or "Reference"),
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

        for wr in wiki_rows[:2]:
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


async def _search_tech_communities(client: httpx.AsyncClient, query: str) -> list[dict[str, Any]]:
    """Query zero-key StackOverflow, Hacker News, and GitHub repositories in parallel."""
    out: list[dict[str, Any]] = []
    try:
        so_req = client.get(
            "https://api.stackexchange.com/2.3/search/advanced",
            params={"order": "desc", "sort": "relevance", "site": "stackoverflow", "q": query, "pagesize": 2},
            timeout=4.0,
        )
        hn_req = client.get(
            "https://hn.algolia.com/api/v1/search",
            params={"query": query, "hitsPerPage": 2},
            timeout=4.0,
        )
        gh_req = client.get(
            "https://api.github.com/search/repositories",
            params={"q": query, "sort": "stars", "per_page": 2},
            headers={"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-Browser"},
            timeout=4.0,
        )

        so_resp, hn_resp, gh_resp = await asyncio.gather(
            so_req, hn_req, gh_req, return_exceptions=True
        )

        if isinstance(gh_resp, httpx.Response) and gh_resp.status_code == 200:
            for repo in (gh_resp.json().get("items") or [])[:2]:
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

        if isinstance(so_resp, httpx.Response) and so_resp.status_code == 200:
            for q_item in (so_resp.json().get("items") or [])[:2]:
                link = str(q_item.get("link") or "")
                title = html.unescape(str(q_item.get("title") or ""))
                if link and title:
                    tags = ", ".join((q_item.get("tags") or [])[:3])
                    out.append(
                        {
                            "kind": "web_article",
                            "title": f"{title} — Stack Overflow",
                            "breadcrumb": link,
                            "badge": "Q&A",
                            "summary": f"Score: {q_item.get('score', 0)} · Answers: {q_item.get('answer_count', 0)}" + (f" · Tags: {tags}" if tags else ""),
                            "url": link,
                        }
                    )

        if isinstance(hn_resp, httpx.Response) and hn_resp.status_code == 200:
            for hit in (hn_resp.json().get("hits") or [])[:2]:
                href = str(hit.get("url") or f"https://news.ycombinator.com/item?id={hit.get('objectID')}")
                title = str(hit.get("title") or "").strip()
                if title and href.startswith("http"):
                    out.append(
                        {
                            "kind": "web_article",
                            "title": title,
                            "breadcrumb": href,
                            "badge": "Tech News",
                            "summary": f"Points: {hit.get('points', 0)} · Comments: {hit.get('num_comments', 0)}",
                            "url": href,
                        }
                    )
    except Exception:
        pass
    return out


async def run_browser_search(raw_query: str) -> dict[str, Any]:
    q = (raw_query or "").strip()
    if not q:
        raise ValueError("Enter a website, search query, CVE, IPv4, GitHub repo, or hash.")

    for prefix in ("cve:", "ip:", "hash:", "gh:"):
        if q.lower().startswith(prefix):
            q = q[len(prefix):].strip()
            break

    results: list[dict[str, Any]] = []
    knowledge_card: dict[str, Any] | None = None
    redirect_url: str | None = None
    intent = "web_search"

    # 1. Direct URL / Domain / host:port -> Validate SSRF safety & return direct redirectUrl
    bare_domain_m = re.fullmatch(r"[A-Za-z0-9.-]+\.([A-Za-z]{2,})(?::\d{2,5})?(?:/.*)?", q)
    is_bare_domain = bool(bare_domain_m and bare_domain_m.group(1).lower() not in NON_DOMAIN_EXTS)
    if (
        q.startswith(("http://", "https://"))
        or is_bare_domain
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
                        headers={"Accept": "application/vnd.github+json", "User-Agent": "RedLoop-Browser"},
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

    # 6. General & Cyber Web Search (parallel, zero-key, zero-Docker, SafeSearch-guarded)
    else:
        allow_adult = bool(ADULT_INTENT_RE.search(q))
        is_tech_query = bool(TECH_INTENT_RE.search(q))
        tokens = _query_tokens(q)
        local_matches = _match_local_kb(q)
        async with httpx.AsyncClient(timeout=6.0) as client:
            tasks: list[Any] = [
                _search_public_web(client, q, allow_adult=allow_adult),
                _search_wiki_and_instant(client, q),
            ]
            if is_tech_query:
                tasks.append(_search_tech_communities(client, q))
            gathered = await asyncio.gather(*tasks)
            web_hits = gathered[0]
            web_card, wiki_hits = gathered[1]
            comm_hits = gathered[2] if is_tech_query else []

        # Filter wiki / official hits against adult spam & weak fuzzy mismatches
        filtered_wiki: list[dict[str, Any]] = []
        for item in wiki_hits:
            u = str(item.get("url") or "")
            t = str(item.get("title") or "")
            s = str(item.get("summary") or "")
            if not allow_adult and _is_adult_content(u, t, s):
                continue
            if _score_web_relevance(q, tokens, t, u, s) <= 0:
                continue
            filtered_wiki.append(item)

        official = [x for x in filtered_wiki if x["kind"] == "web_official"]
        articles = [x for x in filtered_wiki if x["kind"] != "web_official"]

        filtered_comm = [
            x
            for x in comm_hits
            if (allow_adult or not _is_adult_content(str(x.get("url") or ""), str(x.get("title") or ""), str(x.get("summary") or "")))
            and _score_web_relevance(q, tokens, str(x.get("title") or ""), str(x.get("url") or ""), str(x.get("summary") or "")) > 0
        ]

        seen: set[str] = set()
        buckets = (
            (local_matches, official, web_hits, filtered_comm, articles)
            if is_tech_query
            else (official, web_hits, local_matches, articles, filtered_comm)
        )
        for bucket in buckets:
            for item in bucket:
                u = item.get("url")
                if u:
                    norm = u.rstrip("/").lower()
                    if norm in seen:
                        continue
                    seen.add(norm)
                results.append(item)

        if web_card and not allow_adult:
            card_u = str(web_card.get("url") or "")
            if _is_adult_content(card_u, str(web_card.get("title") or ""), str(web_card.get("subtitle") or "")):
                web_card = None
        knowledge_card = web_card

    return {
        "query": q,
        "intent": intent,
        "redirectUrl": redirect_url,
        "scopeBlocked": False,
        "knowledgeCard": knowledge_card,
        "results": results,
    }
