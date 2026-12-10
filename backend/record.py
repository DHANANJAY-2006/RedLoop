"""Records a live campaign run into backend/replays/<technique>.jsonl.

Consumes /api/run SSE from a running backend (same wire format the frontend
sees), so replays are byte-for-byte faithful to what the UI would show.

Usage (backend must be running on host):
    python -m backend.record sqli
    python -m backend.record all --host http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import asyncio
import json
import time
from pathlib import Path

import httpx

from safety import REPLAY_DIR


async def record_one(technique_short: str, host: str) -> Path:
    REPLAY_DIR.mkdir(parents=True, exist_ok=True)
    out_path = REPLAY_DIR / f"{technique_short}.jsonl"

    print(f"▶  recording {technique_short} → {out_path}", flush=True)
    started = time.time()
    entries: list[dict] = []

    url = f"{host.rstrip('/')}/api/run?technique={technique_short}"
    async with httpx.AsyncClient(timeout=150.0) as client:
        async with client.stream("GET", url) as resp:
            if resp.status_code != 200:
                raise SystemExit(f"backend returned {resp.status_code}")
            async for line in resp.aiter_lines():
                if not line.startswith("data:"):
                    continue
                try:
                    ev = json.loads(line[5:].lstrip())
                except json.JSONDecodeError:
                    continue
                rel = round(time.time() - started, 3)
                entries.append({"_ts": rel, "event": ev})
                print(f"   [{rel:6.2f}s] {ev.get('type')}", flush=True)
                if ev.get("type") == "done":
                    break

    with out_path.open("w") as f:
        for entry in entries:
            f.write(json.dumps(entry) + "\n")
    print(f"✓  wrote {len(entries)} events → {out_path}")
    return out_path


async def amain(techniques: list[str], host: str) -> None:
    for t in techniques:
        await record_one(t, host)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("technique", help="sqli | path_traversal | brute_force | all")
    parser.add_argument("--host", default="http://127.0.0.1:8080")
    args = parser.parse_args()

    techniques = (
        ["sqli", "path_traversal", "brute_force"]
        if args.technique == "all"
        else [args.technique]
    )
    asyncio.run(amain(techniques, args.host))


if __name__ == "__main__":
    main()
