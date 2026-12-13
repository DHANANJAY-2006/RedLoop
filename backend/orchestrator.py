"""Runs an end-to-end campaign: Red → logs → Blue → Verifier.

Yields event dicts consumable by the SSE endpoint. Enforces per-run timeout,
daily token budget, and per-IP rate limiting; falls back to replay mode when
any of those block a live run.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import uuid
from pathlib import Path
from typing import AsyncIterator

from anthropic import AsyncAnthropic

import events, safety, verifier
from agents import blue, explainer, red
from logs import log_buffer
from techniques import TECHNIQUES

BENIGN_PATH = Path(__file__).parent / "corpus" / "benign.jsonl"
BLUE_BENIGN_SAMPLE_SIZE = 40


def _load_benign_corpus() -> list[dict]:
    if not BENIGN_PATH.exists():
        return []
    with BENIGN_PATH.open() as f:
        return [json.loads(line) for line in f if line.strip()]


async def _run_live(
    technique,
    run_id: str,
    host: str,
    client: AsyncAnthropic,
    benign_corpus: list[dict],
    asgi_app=None,
) -> AsyncIterator[dict]:
    tokens_used = 0

    # ---------- RED ----------
    yield events.phase("red")
    async for ev in red.run(technique, run_id, host, client, asgi_app=asgi_app):
        if ev.get("type") == "_usage":
            tokens_used += ev.get("input_tokens", 0) + ev.get("output_tokens", 0)
            continue
        yield ev

    attack_logs = [r.to_dict() for r in log_buffer.by_run(run_id)]

    # ---------- BLUE ----------
    yield events.phase("blue")
    rule_yaml: str | None = None
    rng = random.Random(0xA11CE)
    benign_sample = rng.sample(
        benign_corpus, min(BLUE_BENIGN_SAMPLE_SIZE, len(benign_corpus))
    )
    async for ev in blue.run(technique, attack_logs, benign_sample, client):
        if ev.get("type") == "_usage":
            tokens_used += ev.get("input_tokens", 0) + ev.get("output_tokens", 0)
            continue
        yield ev
        if ev.get("type") == "blue_rule":
            rule_yaml = ev.get("yaml")

    # ---------- VERIFIER ----------
    yield events.phase("verifier")
    verifier_result: dict | None = None
    if rule_yaml:
        try:
            result = verifier.evaluate(rule_yaml, attack_logs, benign_corpus)
            if "error" in result:
                yield events.error(f"rule invalid: {result['error']}")
            else:
                yield events.verifier_result(**result)
                verifier_result = result
        except Exception as e:
            yield events.error(f"verifier failed: {e}")
    else:
        yield events.info("no rule emitted — skipping verifier")

    # ---------- RECAP ----------
    if rule_yaml and verifier_result is not None:
        yield events.phase("recap")
        try:
            async for ev in explainer.run(
                technique, attack_logs, rule_yaml, verifier_result, client
            ):
                if ev.get("type") == "_usage":
                    tokens_used += ev.get("input_tokens", 0) + ev.get(
                        "output_tokens", 0
                    )
                    continue
                yield ev
        except Exception as e:
            yield events.error(f"recap failed: {e}")

    safety.budget.record(tokens_used)


async def _replay_then_live_recap(
    technique,
    technique_short: str,
    banner_reason: str,
    client: AsyncAnthropic | None,
) -> AsyncIterator[dict]:
    """Streams the cached replay (Red + Target + Blue + Verifier) and then runs
    the explainer LIVE so the recap is always fresh and personality-appropriate.

    The recap is cheap (~400 tokens), so we don't bother caching it.
    """
    entries = safety.load_replay_entries(technique_short)
    if not entries:
        yield events.error(f"no replay for {technique_short}")
        return

    rule_yaml: str | None = None
    verifier_result: dict | None = None
    attack_logs: list[dict] = []

    for entry in entries:
        event = entry.get("event") or {}
        t = event.get("type")
        if t == "blue_rule":
            rule_yaml = event.get("yaml")
        elif t == "verifier_result":
            verifier_result = {k: v for k, v in event.items() if k != "type"}
        elif t == "target_log":
            rec = event.get("record")
            if isinstance(rec, dict):
                attack_logs.append(rec)

    # Stream the cached events; keep recorded recap if no live Anthropic key is set.
    skip = {"recap_token", "recap_done"} if client is not None else set()
    async for ev in safety.play_replay_entries(
        entries, banner_reason, skip_types=skip
    ):
        yield ev

    # Live recap on top of the replayed run.
    if client is not None and rule_yaml and verifier_result is not None:
        try:
            yield events.phase("recap")
            async for ev in explainer.run(
                technique, attack_logs, rule_yaml, verifier_result, client
            ):
                if ev.get("type") == "_usage":
                    continue
                yield ev
        except Exception as e:
            yield events.error(f"recap failed: {e}")


async def run_campaign(
    technique_short: str,
    host: str,
    client_ip: str = "unknown",
    asgi_app=None,
) -> AsyncIterator[dict]:
    if technique_short not in TECHNIQUES:
        yield events.error(f"unknown technique: {technique_short}")
        return

    technique = TECHNIQUES[technique_short]
    run_id = f"run-{uuid.uuid4().hex[:10]}"

    api_key = os.environ.get("ANTHROPIC_API_KEY")
    client = AsyncAnthropic(api_key=api_key) if api_key else None

    # ----- Rate limit -----
    allowed, retry_in = safety.rate_limiter.check(client_ip)
    if not allowed:
        if safety.has_replay(technique_short):
            yield events.info(
                f"Rate limit: this IP just ran a campaign "
                f"({retry_in}s left). Playing a recorded run with a fresh recap."
            )
            async for ev in _replay_then_live_recap(
                technique, technique_short, f"rate-limited for {retry_in}s", client
            ):
                yield ev
            yield events.done()
            return
        yield events.error(
            f"Rate limit: try again in {retry_in}s (no replay available)."
        )
        yield events.done()
        return

    # ----- Budget -----
    remaining = safety.budget.remaining()
    if remaining <= 0:
        if safety.has_replay(technique_short):
            async for ev in _replay_then_live_recap(
                technique, technique_short, "daily budget hit", client
            ):
                yield ev
            yield events.done()
            return
        yield events.error("Daily budget reached and no replay available.")
        yield events.done()
        return

    yield events.info(
        f"Campaign starting: {technique.NAME}  run_id={run_id}  "
        f"budget_remaining={remaining} tokens"
    )

    if client is None:
        if safety.has_replay(technique_short):
            async for ev in _replay_then_live_recap(
                technique, technique_short, "offline standalone mode", None
            ):
                yield ev
            yield events.done()
            return
        yield events.error("ANTHROPIC_API_KEY not set and no replay available")
        yield events.done()
        return

    benign_corpus = _load_benign_corpus()

    async def _guarded() -> AsyncIterator[dict]:
        try:
            async for ev in _run_live(
                technique, run_id, host, client, benign_corpus, asgi_app=asgi_app
            ):
                yield ev
        except asyncio.CancelledError:
            raise
        except Exception as e:
            yield events.error(f"campaign failed: {e}")

    try:
        # Per-run hard timeout, streamed.
        agen = _guarded()
        deadline = asyncio.get_event_loop().time() + safety.PER_RUN_TIMEOUT_SEC
        while True:
            remaining_time = deadline - asyncio.get_event_loop().time()
            if remaining_time <= 0:
                yield events.error(
                    f"Run exceeded {safety.PER_RUN_TIMEOUT_SEC}s timeout — aborted."
                )
                break
            try:
                ev = await asyncio.wait_for(agen.__anext__(), timeout=remaining_time)
            except StopAsyncIteration:
                break
            except asyncio.TimeoutError:
                yield events.error(
                    f"Run exceeded {safety.PER_RUN_TIMEOUT_SEC}s timeout — aborted."
                )
                break
            yield ev
    finally:
        yield events.done()
