"""Safety + cost controls for the public demo.

Three layers:

1. RateLimiter — in-memory per-IP bucket. Allows 1 live run per hour; overflow
   falls back to replay mode.
2. Budget     — daily token budget. When exceeded, /api/run serves a pre-recorded
   replay instead of calling the live API.
3. Replay loader — plays back events from backend/replays/<technique>.jsonl,
   preserving rough timing so the UI still feels live.

Thread-safety: we rely on the GIL for the dicts; this runs on a single Fly
machine. Replace with Redis if we ever scale past that.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import json
import os
import threading
from pathlib import Path
from typing import AsyncIterator

REPLAY_DIR = Path(__file__).resolve().parent / "replays"

RATE_LIMIT_WINDOW_SEC = int(os.environ.get("RATE_LIMIT_WINDOW_SEC", "60"))
DAILY_TOKEN_BUDGET = int(os.environ.get("DAILY_TOKEN_BUDGET", "1000000"))
PER_RUN_TIMEOUT_SEC = int(os.environ.get("PER_RUN_TIMEOUT_SEC", "90"))


class RateLimiter:
    def __init__(self, window_sec: int = RATE_LIMIT_WINDOW_SEC) -> None:
        self._window = window_sec
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def check(self, ip: str) -> tuple[bool, int]:
        """Returns (allowed, seconds_until_next_allowed)."""
        import time

        now = time.time()
        with self._lock:
            last = self._last.get(ip, 0.0)
            elapsed = now - last
            if elapsed < self._window:
                return False, int(self._window - elapsed)
            self._last[ip] = now
            return True, 0


class Budget:
    def __init__(self, daily_limit: int = DAILY_TOKEN_BUDGET) -> None:
        self._limit = daily_limit
        self._date: str | None = None
        self._used = 0
        self._lock = threading.Lock()

    def _today(self) -> str:
        return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")

    def remaining(self) -> int:
        with self._lock:
            today = self._today()
            if self._date != today:
                self._date = today
                self._used = 0
            return max(0, self._limit - self._used)

    def record(self, tokens: int) -> None:
        with self._lock:
            today = self._today()
            if self._date != today:
                self._date = today
                self._used = 0
            self._used += max(0, tokens)


rate_limiter = RateLimiter()
budget = Budget()


def replay_path(technique_short: str) -> Path:
    return REPLAY_DIR / f"{technique_short}.jsonl"


def has_replay(technique_short: str) -> bool:
    return replay_path(technique_short).exists()


def load_replay_entries(technique_short: str) -> list[dict]:
    """Loads the raw JSONL entries (each = {"_ts", "event"}) for a technique."""
    path = replay_path(technique_short)
    if not path.exists():
        return []
    entries: list[dict] = []
    with path.open() as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return entries


async def play_replay_entries(
    entries: list[dict],
    banner_reason: str,
    skip_types: set[str] | None = None,
) -> AsyncIterator[dict]:
    """Streams pre-loaded replay events with realistic pacing.

    skip_types: any event types to drop from the stream (e.g. old recap events
    that will be regenerated live).
    """
    skip = skip_types or set()

    yield {
        "type": "info",
        "message": f"Replay mode — {banner_reason}. This is a recorded run, not live.",
    }

    prev_ts: float | None = None
    for entry in entries:
        event = entry.get("event")
        if event is None:
            continue
        if event.get("type") in skip:
            continue
        ts = entry.get("_ts")
        if prev_ts is not None and ts is not None:
            delay = min(1.2, max(0.0, ts - prev_ts))
            if delay > 0:
                await asyncio.sleep(delay)
        prev_ts = ts if ts is not None else prev_ts
        yield event


async def play_replay(
    technique_short: str,
    banner_reason: str,
) -> AsyncIterator[dict]:
    """Backwards-compat: streams a replay end-to-end, no live recap."""
    entries = load_replay_entries(technique_short)
    if not entries:
        yield {"type": "error", "message": f"no replay available for {technique_short}"}
        return
    async for ev in play_replay_entries(entries, banner_reason):
        yield ev
