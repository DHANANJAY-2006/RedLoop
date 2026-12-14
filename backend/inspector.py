"""RedLoop Web Inspector backend engine:
- SSRF-guarded HTTP Repeater (/api/inspector/repeat) for manual single-request inspection
- Statistical Token Entropy & Randomness Analyzer (/api/inspector/entropy)
"""

from __future__ import annotations

import math
import time
from collections import Counter
from typing import Any

import httpx

from shield import validate_public_url

ALLOWED_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}
MAX_BODY_PREVIEW = 120_000


def _passive_response_notes(url: str, headers: dict[str, str]) -> list[dict[str, str]]:
    lower = {k.lower(): v for k, v in headers.items()}
    notes: list[dict[str, str]] = []
    if url.startswith("https://") and "strict-transport-security" not in lower:
        notes.append({"severity": "medium", "title": "Missing HSTS header"})
    if "content-security-policy" not in lower:
        notes.append({"severity": "medium", "title": "Missing Content-Security-Policy header"})
    if "x-frame-options" not in lower and "frame-ancestors" not in lower.get("content-security-policy", ""):
        notes.append({"severity": "low", "title": "Missing clickjacking protection (X-Frame-Options / frame-ancestors)"})
    if "x-content-type-options" not in lower:
        notes.append({"severity": "low", "title": "Missing X-Content-Type-Options: nosniff"})
    if lower.get("access-control-allow-origin") == "*":
        notes.append({"severity": "medium", "title": "Wildcard CORS (Access-Control-Allow-Origin: *)"})
    for srv_hdr in ("server", "x-powered-by"):
        if srv_hdr in lower:
            notes.append({"severity": "info", "title": f"Technology banner exposed: {srv_hdr}={lower[srv_hdr]}"})
    return notes


async def repeat_http_request(
    method: str,
    url: str,
    headers: dict[str, str] | None = None,
    body: str | None = None,
    follow_redirects: bool = False,
) -> dict[str, Any]:
    m = (method or "GET").strip().upper()
    if m not in ALLOWED_METHODS:
        raise ValueError(f"Unsupported HTTP method '{m}'. Allowed: {', '.join(sorted(ALLOWED_METHODS))}.")

    safe_url = validate_public_url(url)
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
            timeout=10.0,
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
            "notes": _passive_response_notes(str(resp.url), resp_headers),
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

    # Check bit-level balance (0 vs 1 bits across UTF-8 bytes)
    ones = 0
    total_bits = 0
    for ch in joined.encode("utf-8", errors="ignore"):
        ones += ch.bit_count()
        total_bits += 8
    bit_ones_pct = round((ones / total_bits) * 100.0, 2) if total_bits else 50.0

    # Positional variance: how many positions vary across samples
    min_len = min(lengths)
    varying_positions = 0
    for idx in range(min_len):
        if len({t[idx] for t in cleaned}) > 1:
            varying_positions += 1

    if duplicates > 0 or effective_bits < 48:
        rating = "Weak"
        summary = "Low effective entropy or duplicate tokens observed; vulnerable to prediction/guessing."
    elif effective_bits < 96:
        rating = "Moderate"
        summary = "Moderate randomness; consider >= 128 bits of CSPRNG entropy for session/CSRF tokens."
    else:
        rating = "Strong"
        summary = "High effective entropy with good character distribution across sampled tokens."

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
        "shannonBitsPerChar": round(shannon_per_char, 3),
        "effectiveBits": effective_bits,
        "bitOnesPct": bit_ones_pct,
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
