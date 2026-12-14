"""RedLoop Web Inspector backend engine:
- SSRF-guarded HTTP Repeater (/api/inspector/repeat) with query-preserving URL normalization
- Passive security & hygiene response auditor (/api/inspector/audit)
- Safe cURL command parser (/api/inspector/parse-curl)
- Statistical Token Entropy & Randomness Analyzer (/api/inspector/entropy)
"""

from __future__ import annotations

import math
import re
import shlex
import time
from collections import Counter
from typing import Any
from urllib.parse import urlparse

import httpx

from shield import validate_public_url

ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
MAX_BODY_PREVIEW = 120_000

_BODY_PASSIVE_CHECKS: list[tuple[str, str, str, re.Pattern[str], str, str]] = [
    (
        "secret-aws-key",
        "high",
        "Exposed Secret",
        "Potential AWS Access Key ID in response",
        r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
        "Rotate the credential immediately and move secrets to server-side environment storage.",
    ),
    (
        "secret-private-key",
        "critical",
        "Exposed Secret",
        "PEM Private Key header detected in response",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
        "Remove private key material from public endpoints and revoke affected certificates.",
    ),
    (
        "secret-github-token",
        "high",
        "Exposed Secret",
        "GitHub personal/OAuth token pattern detected",
        r"\bgh[pousr]_[A-Za-z0-9_]{24,}\b",
        "Revoke the token in GitHub Settings and audit repository access logs.",
    ),
    (
        "source-map-ref",
        "low",
        "Information Disclosure",
        "JavaScript/CSS Source Map reference exposed",
        r"(?://|/\*)[#@]\s*sourceMappingURL=([^\s*]+)",
        "Avoid publishing .map files on production origins unless intended for public debugging.",
    ),
    (
        "stack-trace-leak",
        "medium",
        "Error Hygiene",
        "Verbose server stack trace or SQL error in response",
        r"(?:Traceback \(most recent call last\):|SQLSTATE\[[0-9A-Z]+\]|System\.[A-Za-z]+Exception:|at [a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.(?:java|cs|py|rb):\d+\))",
        "Disable verbose debug error pages in production and log traces server-side only.",
    ),
    (
        "internal-ip-leak",
        "info",
        "Information Disclosure",
        "Private RFC1918 IPv4 address referenced in body",
        r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b",
        "Review whether internal infrastructure addresses are intentionally surfaced.",
    ),
]


def _normalize_repeater_url(raw_url: str) -> str:
    candidate = (raw_url or "").strip()
    if not candidate:
        raise ValueError("Enter a URL to send.")
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parsed = urlparse(candidate)
    # Validate scheme, hostname, and private/metadata IP blocking via shield.validate_public_url
    base_path = parsed.path if parsed.path else "/"
    validated_base = validate_public_url(f"{parsed.scheme}://{parsed.netloc}{base_path}")
    # Preserve the full path (including trailing slash if non-root was requested) and query string
    validated_parsed = urlparse(validated_base)
    rebuilt_path = parsed.path or "/"
    out = f"{validated_parsed.scheme}://{validated_parsed.netloc}{rebuilt_path}"
    if parsed.query:
        out = f"{out}?{parsed.query}"
    return out


def audit_passive_response(
    url: str,
    headers: dict[str, str],
    body: str = "",
    custom_rules: list[dict[str, str]] | None = None,
) -> list[dict[str, str]]:
    lower = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    notes: list[dict[str, str]] = []

    def add_note(
        rule_id: str,
        severity: str,
        category: str,
        title: str,
        detail: str,
        remediation: str,
        evidence: str = "",
    ) -> None:
        notes.append(
            {
                "id": rule_id,
                "severity": severity,
                "category": category,
                "title": title,
                "detail": detail,
                "remediation": remediation,
                "evidence": evidence[:180],
            }
        )

    if url.startswith("https://") and "strict-transport-security" not in lower:
        add_note(
            "hdr-missing-hsts",
            "medium",
            "Transport Security",
            "Missing HSTS header",
            "HTTPS response does not include Strict-Transport-Security.",
            "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        )

    csp = lower.get("content-security-policy", "")
    if not csp:
        add_note(
            "hdr-missing-csp",
            "medium",
            "Browser Hardening",
            "Missing Content-Security-Policy header",
            "No CSP policy restricts script or resource origins.",
            "Define a restrictive Content-Security-Policy for scripts, frames, and connections.",
        )
    elif "'unsafe-inline'" in csp or "'unsafe-eval'" in csp:
        add_note(
            "hdr-weak-csp",
            "low",
            "Browser Hardening",
            "Permissive CSP directives detected",
            "Content-Security-Policy permits 'unsafe-inline' or 'unsafe-eval'.",
            "Migrate inline scripts to cryptographic nonces or hashes.",
            csp,
        )

    if "x-frame-options" not in lower and "frame-ancestors" not in csp.lower():
        add_note(
            "hdr-missing-xfo",
            "low",
            "Clickjacking",
            "Missing clickjacking protection",
            "Neither X-Frame-Options nor CSP frame-ancestors is present.",
            "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
        )

    if lower.get("x-content-type-options", "").lower() != "nosniff":
        add_note(
            "hdr-missing-nosniff",
            "low",
            "MIME Sniffing",
            "Missing X-Content-Type-Options: nosniff",
            "Browsers may MIME-sniff response payloads if header is absent.",
            "Send X-Content-Type-Options: nosniff on all HTTP responses.",
        )

    if "referrer-policy" not in lower:
        add_note(
            "hdr-missing-referrer",
            "info",
            "Privacy Hygiene",
            "Missing Referrer-Policy header",
            "Outbound navigation may leak path/query context via Referer.",
            "Set Referrer-Policy: strict-origin-when-cross-origin or no-referrer.",
        )

    if lower.get("access-control-allow-origin") == "*":
        add_note(
            "hdr-wildcard-cors",
            "medium",
            "CORS Policy",
            "Wildcard CORS (Access-Control-Allow-Origin: *)",
            "Any external origin can read uncredentialed responses from this endpoint.",
            "Restrict Access-Control-Allow-Origin to explicit trusted origins if data is sensitive.",
            lower.get("access-control-allow-origin", ""),
        )

    for srv_hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if srv_hdr in lower:
            add_note(
                f"hdr-banner-{srv_hdr}",
                "info",
                "Fingerprinting",
                f"Technology banner exposed: {srv_hdr}={lower[srv_hdr]}",
                "Response reveals server or runtime version metadata.",
                f"Strip or minimize the {srv_hdr} header at the reverse proxy.",
                f"{srv_hdr}: {lower[srv_hdr]}",
            )

    set_cookie = lower.get("set-cookie", "")
    if set_cookie:
        sc_low = set_cookie.lower()
        missing_flags: list[str] = []
        if "httponly" not in sc_low:
            missing_flags.append("HttpOnly")
        if url.startswith("https://") and "secure" not in sc_low:
            missing_flags.append("Secure")
        if "samesite" not in sc_low:
            missing_flags.append("SameSite")
        if missing_flags:
            add_note(
                "hdr-cookie-flags",
                "medium",
                "Session Security",
                f"Cookie missing {', '.join(missing_flags)} attribute(s)",
                "Session/state cookies without defensive attributes increase exposure risk.",
                "Add HttpOnly, Secure, and SameSite=Lax/Strict attributes on sensitive cookies.",
                set_cookie,
            )

    sample_body = (body or "")[:MAX_BODY_PREVIEW]
    if sample_body:
        for rule_id, severity, category, title, pattern, remediation in _BODY_PASSIVE_CHECKS:
            match = re.search(pattern, sample_body)
            if match:
                excerpt = match.group(0)
                if rule_id.startswith("secret-") and len(excerpt) > 10:
                    excerpt = f"{excerpt[:6]}...{excerpt[-4:]}"
                add_note(
                    rule_id,
                    severity,
                    category,
                    title,
                    f"Matched pattern in response body ({len(sample_body)} chars inspected).",
                    remediation,
                    excerpt,
                )

    for idx, rule in enumerate(custom_rules or []):
        pattern_raw = str(rule.get("pattern") or "").strip()
        if not pattern_raw or len(pattern_raw) > 200:
            continue
        name = str(rule.get("name") or f"Custom Rule #{idx + 1}")[:80]
        severity = str(rule.get("severity") or "info").lower()
        if severity not in {"critical", "high", "medium", "low", "info"}:
            severity = "info"
        target = str(rule.get("target") or "both").lower()
        try:
            rx = re.compile(pattern_raw, re.IGNORECASE)
        except re.error:
            continue

        haystack = ""
        if target in {"headers", "both"}:
            haystack += "\n".join(f"{k}: {v}" for k, v in headers.items()) + "\n"
        if target in {"body", "both"}:
            haystack += sample_body
        m = rx.search(haystack[:MAX_BODY_PREVIEW])
        if m:
            add_note(
                f"custom-{idx}-{name[:16]}",
                severity,
                "Custom Passive Rule",
                name,
                f"Matched custom {target} pattern '{pattern_raw}'.",
                "Review match context against your application security baseline.",
                m.group(0),
            )

    return notes


def parse_curl_command(command: str) -> dict[str, Any]:
    """Safely parse a pasted cURL command into {method, url, headers, body}."""
    raw = (command or "").strip()
    if not raw:
        raise ValueError("Paste a cURL command first.")
    # Collapse backslash newlines common in DevTools Copy as cURL
    normalized = raw.replace("\\\r\n", " ").replace("\\\n", " ")
    try:
        tokens = shlex.split(normalized)
    except ValueError as exc:
        raise ValueError(f"Could not parse cURL syntax: {exc}") from exc

    if not tokens:
        raise ValueError("Empty cURL command.")
    if tokens[0].lower() == "curl":
        tokens = tokens[1:]

    method: str | None = None
    url = ""
    headers: dict[str, str] = {}
    body_parts: list[str] = []

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in {"-X", "--request"} and i + 1 < len(tokens):
            method = tokens[i + 1].upper()
            i += 2
            continue
        if tok in {"-H", "--header"} and i + 1 < len(tokens):
            hdr = tokens[i + 1]
            if ":" in hdr:
                k, v = hdr.split(":", 1)
                headers[k.strip()] = v.strip()
            i += 2
            continue
        if tok in {"-A", "--user-agent"} and i + 1 < len(tokens):
            headers["User-Agent"] = tokens[i + 1]
            i += 2
            continue
        if tok in {"-b", "--cookie"} and i + 1 < len(tokens):
            headers["Cookie"] = tokens[i + 1]
            i += 2
            continue
        if tok in {"-d", "--data", "--data-raw", "--data-binary", "--data-ascii"} and i + 1 < len(tokens):
            body_parts.append(tokens[i + 1])
            i += 2
            continue
        if tok in {"--url"} and i + 1 < len(tokens):
            url = tokens[i + 1]
            i += 2
            continue
        if tok in {"-I", "--head"}:
            method = "HEAD"
            i += 1
            continue
        if tok.startswith("-"):
            # Skip known 1-arg flags cleanly without choking
            if tok in {"-u", "--user", "--connect-timeout", "-m", "--max-time"} and i + 1 < len(tokens):
                i += 2
            else:
                i += 1
            continue
        if not url:
            url = tok
        i += 1

    if not url:
        raise ValueError("No URL found in the pasted cURL command.")

    body = "&".join(body_parts) if body_parts else ""
    final_method = method or ("POST" if body else "GET")
    if final_method not in ALLOWED_METHODS:
        final_method = "GET"

    return {
        "method": final_method,
        "url": url,
        "headers": headers,
        "body": body,
    }


async def repeat_http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    follow_redirects: bool = False,
    custom_rules: list[dict[str, str]] | None = None,
) -> dict[str, Any]:
    m = (method or "GET").strip().upper()
    if m not in ALLOWED_METHODS:
        raise ValueError(f"Unsupported HTTP method '{m}'. Allowed: {', '.join(sorted(ALLOWED_METHODS))}.")

    safe_url = _normalize_repeater_url(url)
    clean_headers: dict[str, str] = {}
    for k, v in (headers or {}).items():
        ks = str(k).strip()
        if not ks or ks.lower() in {"host", "content-length"}:
            continue
        clean_headers[ks] = str(v)

    if "User-Agent" not in {k.title(): v for k, v in clean_headers.items()}:
        clean_headers["User-Agent"] = "RedLoop-Repeater/1.0"

    content = body.encode("utf-8") if body and m not in {"GET", "HEAD"} else None

    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            timeout=12.0,
            follow_redirects=follow_redirects,
        ) as client:
            resp = await client.request(
                m,
                safe_url,
                headers=clean_headers,
                content=content,
            )
    except httpx.HTTPError as exc:
        raise ValueError(f"Request failed: {exc}") from exc

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    resp_headers = {k: v for k, v in resp.headers.items()}
    raw_text = resp.text or ""
    truncated = len(raw_text) > MAX_BODY_PREVIEW
    body_out = raw_text[:MAX_BODY_PREVIEW]

    return {
        "request": {
            "method": m,
            "url": safe_url,
            "headers": clean_headers,
        },
        "response": {
            "status": resp.status_code,
            "reason": resp.reason_phrase or "",
            "finalUrl": str(resp.url),
            "elapsedMs": elapsed_ms,
            "bytes": len(resp.content),
            "headers": resp_headers,
            "body": body_out,
            "truncated": truncated,
            "notes": audit_passive_response(
                str(resp.url),
                resp_headers,
                body_out,
                custom_rules=custom_rules,
            ),
        },
    }


def analyze_token_entropy(tokens: list[str]) -> dict[str, Any]:
    cleaned = [t.strip() for t in tokens if t and t.strip()]
    if len(cleaned) < 2:
        raise ValueError("Provide at least 2 sample tokens (one per line) to analyze randomness.")
    if len(cleaned) > 5000:
        cleaned = cleaned[:5000]

    lengths = [len(t) for t in cleaned]
    avg_len = sum(lengths) / len(lengths)
    joined = "".join(cleaned)
    total_chars = len(joined)
    counts = Counter(joined)

    shannon_per_char = 0.0
    for c in counts.values():
        p = c / total_chars
        shannon_per_char -= p * math.log2(p)

    effective_bits = round(shannon_per_char * avg_len, 1)
    unique_count = len(set(cleaned))
    duplicates = len(cleaned) - unique_count

    has_lower = any("a" <= ch <= "z" for ch in joined)
    has_upper = any("A" <= ch <= "Z" for ch in joined)
    has_digit = any("0" <= ch <= "9" for ch in joined)
    has_symbol = any(not ch.isalnum() for ch in joined)

    # Bit-level balance across UTF-8 bytes
    ones = 0
    total_bits = 0
    raw_bytes = joined.encode("utf-8", errors="ignore")
    for ch in raw_bytes:
        ones += ch.bit_count()
        total_bits += 8
    bit_ones_pct = round((ones / total_bits) * 100.0, 2) if total_bits else 50.0

    # Positional variance across shortest common prefix
    min_len = min(lengths)
    varying_positions = 0
    for idx in range(min_len):
        if len({t[idx] for t in cleaned}) > 1:
            varying_positions += 1
    pos_variance_pct = round((varying_positions / min_len) * 100.0, 1) if min_len else 0.0

    # Lag-1 byte serial correlation across samples (ideal near 0.0)
    serial_corr = 0.0
    if len(raw_bytes) >= 4:
        mean_b = sum(raw_bytes) / len(raw_bytes)
        num = sum((raw_bytes[i] - mean_b) * (raw_bytes[i + 1] - mean_b) for i in range(len(raw_bytes) - 1))
        den = sum((b - mean_b) ** 2 for b in raw_bytes)
        if den > 0:
            serial_corr = round(num / den, 4)

    if duplicates > 0 or effective_bits < 48 or abs(bit_ones_pct - 50.0) > 18.0:
        rating = "Weak"
        summary = "Low effective entropy, bit bias, or duplicate tokens observed; vulnerable to prediction/guessing."
    elif effective_bits < 96:
        rating = "Moderate"
        summary = "Moderate randomness; consider >= 128 bits of CSPRNG entropy for session/CSRF tokens."
    else:
        rating = "Strong"
        summary = "High effective entropy with balanced bit distribution across sampled tokens."

    top_chars = [
        {"char": ch, "count": cnt, "pct": round((cnt / total_chars) * 100.0, 2)}
        for ch, cnt in counts.most_common(12)
    ]

    return {
        "sampleCount": len(cleaned),
        "uniqueCount": unique_count,
        "duplicates": duplicates,
        "minLength": min_len,
        "maxLength": max(lengths),
        "avgLength": round(avg_len, 1),
        "varyingPositions": varying_positions,
        "posVariancePct": pos_variance_pct,
        "shannonBitsPerChar": round(shannon_per_char, 3),
        "effectiveBits": effective_bits,
        "bitOnesPct": bit_ones_pct,
        "serialCorrelation": serial_corr,
        "charset": {
            "lowercase": has_lower,
            "uppercase": has_upper,
            "digits": has_digit,
            "symbols": has_symbol,
            "uniqueChars": len(counts),
        },
        "rating": rating,
        "summary": summary,
        "topChars": top_chars,
    }
