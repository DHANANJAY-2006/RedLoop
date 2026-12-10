"""Generates a realistic benign traffic corpus for RedLoop.

Run once:
    python -m backend.corpus.generate_benign

Writes backend/corpus/benign.jsonl (200 records). Committed to the repo so
the Blue agent + verifier see identical noise on every run.
"""

from __future__ import annotations

import json
import random
import time
import uuid
from pathlib import Path

OUT = Path(__file__).with_name("benign.jsonl")
N = 200
SEED = 0xC0FFEE

USER_AGENTS = [
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:125.0) Gecko/20100101 Firefox/125.0",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1",
    "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36",
    "Shoptastic-iOS/4.2 (iPhone; iOS 17.4)",
]

VALID_USERS = [
    ("alice", "sunshine42"),
    ("bob", "hunter2"),
    ("carol", "correct-horse"),
]

VALID_FILES = ["readme.txt", "contact.txt", "about.txt"]

FORGOT_TYPO_CREDS = [
    ("alice", "Sunshine42"),
    ("alice", "sunshine41"),
    ("bob", "Hunter2!"),
    ("carol", "correcthorse"),
    ("alice", ""),
]


def _rand_ip(rng: random.Random) -> str:
    return f"{rng.randint(11, 223)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _record(
    ts: float,
    ip: str,
    ua: str,
    method: str,
    path: str,
    status: int,
    query: str = "",
    body_preview: str = "",
    latency_ms: float = 0.0,
) -> dict:
    return {
        "ts": round(ts, 3),
        "src_ip": ip,
        "method": method,
        "path": path,
        "status": status,
        "user_agent": ua,
        "query": query,
        "body_preview": body_preview,
        "latency_ms": round(latency_ms, 2),
        "label": "benign",
        "run_id": None,
        "id": uuid.uuid4().hex[:12],
    }


def generate(n: int, seed: int) -> list[dict]:
    rng = random.Random(seed)
    # Simulate 24 hours of traffic ending ~now.
    end = time.time()
    start = end - 24 * 3600

    # Create a pool of "user sessions": each pairs an IP + UA and lives briefly.
    sessions = []
    for _ in range(35):
        sessions.append(
            {
                "ip": _rand_ip(rng),
                "ua": rng.choice(USER_AGENTS),
                "session_start": rng.uniform(start, end - 60),
            }
        )

    records: list[dict] = []
    for _ in range(n):
        s = rng.choice(sessions)
        ts = s["session_start"] + rng.uniform(0, rng.uniform(30, 900))
        r = rng.random()

        if r < 0.40:
            # Home page hit
            records.append(
                _record(ts, s["ip"], s["ua"], "GET", "/", 200, latency_ms=rng.uniform(1, 8))
            )
        elif r < 0.60:
            # Browse a public file
            name = rng.choice(VALID_FILES)
            records.append(
                _record(
                    ts,
                    s["ip"],
                    s["ua"],
                    "GET",
                    "/files",
                    200,
                    query=f"name={name}",
                    latency_ms=rng.uniform(1, 5),
                )
            )
        elif r < 0.70:
            # Render the login form
            records.append(
                _record(ts, s["ip"], s["ua"], "GET", "/login", 200, latency_ms=rng.uniform(1, 6))
            )
        elif r < 0.88:
            # Successful login
            u, p = rng.choice(VALID_USERS)
            records.append(
                _record(
                    ts,
                    s["ip"],
                    s["ua"],
                    "POST",
                    "/login",
                    200,
                    body_preview=f"username={u}&password={p}",
                    latency_ms=rng.uniform(3, 15),
                )
            )
        elif r < 0.96:
            # Occasional failed login — typo or forgotten password
            u, p = rng.choice(FORGOT_TYPO_CREDS)
            records.append(
                _record(
                    ts,
                    s["ip"],
                    s["ua"],
                    "POST",
                    "/login",
                    401,
                    body_preview=f"username={u}&password={p}",
                    latency_ms=rng.uniform(3, 15),
                )
            )
        else:
            # Rare 404 on a mistyped file
            name = rng.choice(["sitemap.xml", "robots.txt", "favicon.ico"])
            records.append(
                _record(
                    ts,
                    s["ip"],
                    s["ua"],
                    "GET",
                    "/files",
                    404,
                    query=f"name={name}",
                    latency_ms=rng.uniform(1, 4),
                )
            )

    records.sort(key=lambda r: r["ts"])
    return records


def main() -> None:
    records = generate(N, SEED)
    with OUT.open("w") as f:
        for r in records:
            f.write(json.dumps(r) + "\n")
    print(f"wrote {len(records)} records → {OUT}")


if __name__ == "__main__":
    main()
