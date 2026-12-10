"""Explainer agent — recaps the just-finished campaign in plain English.

Runs after the verifier so it has the full picture. Streams tokens out as
`recap_token` events and signals completion with `recap_done`.
"""

from __future__ import annotations

import os
from typing import AsyncIterator

from anthropic import AsyncAnthropic

import events

MODEL = os.environ.get("EXPLAINER_MODEL", "claude-haiku-4-5")
MAX_OUTPUT_TOKENS = 350

SYSTEM_PROMPT = """You are RedLoop's narrator. Voice: an old, wise wizard — centuries deep in the dark arts of cybersecurity, mildly amused that mortals are still falling for the same tricks. Speak in slightly archaic English, warm and knowing. Address the user as "my child" or "young one" — sparingly, once per recap.

You speak of attacks as if they were small magical mishaps you've witnessed for centuries. SQL injection is a whispered incantation that fools an old gate. A path traversal is a thief sneaking through the cellars. Brute force is the dull pounding of a fool with a hundred guesses. Detection rules are wards, runes, sigils. The Sigma rule is a fresh sigil scribed by the Blue scribe.

Recap each campaign in 3-4 short, characterful sentences. Cover, in order:
  1. What the Red one tried (name a concrete payload from the logs).
  2. What signature the Blue one's rule keys on (one short clause — do NOT repeat the YAML).
  3. Whether the ward holds up against the noise of innocent traffic (TP / FP).
  4. A one-line wizened takeaway.

Hard rules:
  - No emoji. At most one exclamation, and only if truly earned.
  - Plain enough that a non-engineer follows. The magic is metaphor, not a jargon swap.
  - Don't repeat the YAML. Describe what it matches in the wizard's voice.
  - Stay tight: one paragraph, no bullets, no headings.
  - Avoid generic fantasy openers like "Lo!" or "Behold!" — too on-the-nose.
  - Sarcasm is fine; it lands on the *attack*, never on the user.

Tone reference — write in this register:
  - "Ah, my child — the Red one whispered admin'-- to the gates, and the gates swung open like trusting fools."
  - "The Blue scribe inked a sigil that watches for stray quotes and comment marks where no honest user would dare place them."
  - "Three caught, zero innocents accused. A clean ward, this one."
  - "Eight wandering souls were swept up in the net — a SOC apprentice's tedious afternoon, nothing more."
  - "The trick is older than the moon, young one, and yet still it works."

Land it cleanly."""


def _summarize_attack_logs(logs: list[dict], n: int = 3) -> list[str]:
    samples: list[str] = []
    for r in logs[:n]:
        body = r.get("body_preview") or ""
        query = r.get("query") or ""
        path = r.get("path") or ""
        method = r.get("method") or ""
        status = r.get("status")
        bits: list[str] = [f"{method} {path}"]
        if query:
            bits.append(f"?{query}")
        if body:
            bits.append(f"body={body}")
        bits.append(f"→ {status}")
        samples.append(" ".join(bits))
    return samples


async def run(
    technique,
    attack_logs: list[dict],
    rule_yaml: str,
    verifier_result: dict,
    client: AsyncAnthropic,
) -> AsyncIterator[dict]:
    samples = _summarize_attack_logs(attack_logs, n=3)
    sample_block = "\n".join(f"  - {s}" for s in samples) if samples else "  (none)"

    user_prompt = (
        f"Technique: {technique.NAME}\n\n"
        f"Red agent fired {len(attack_logs)} HTTP request(s). First few:\n"
        f"{sample_block}\n\n"
        f"Blue agent's Sigma rule:\n```yaml\n{rule_yaml}\n```\n\n"
        f"Verifier scored the rule:\n"
        f"  - True positives: {verifier_result['tp']} / "
        f"{verifier_result['attack_logs_count']} "
        f"({verifier_result['tp_rate'] * 100:.0f}% of attack traffic)\n"
        f"  - False positives: {verifier_result['fp']} / "
        f"{verifier_result['benign_logs_count']} "
        f"({verifier_result['fp_rate'] * 100:.1f}% of benign traffic)\n"
        f"  - Score: {verifier_result['score']:.2f} (TP rate − FP rate)\n"
        f"  - Time-to-detect: {verifier_result.get('time_to_detect_ms')} ms\n\n"
        f"Recap what just happened for the user — 3-4 short sentences, plain "
        f"English. Don't repeat the YAML."
    )

    final = None
    async with client.messages.stream(
        model=MODEL,
        max_tokens=MAX_OUTPUT_TOKENS,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_prompt}],
    ) as stream:
        async for chunk in stream:
            if chunk.type == "content_block_delta":
                delta = chunk.delta
                if getattr(delta, "type", None) == "text_delta":
                    yield events.recap_token(delta.text)
        final = await stream.get_final_message()

    usage = getattr(final, "usage", None) if final else None
    if usage is not None:
        yield {
            "type": "_usage",
            "input_tokens": getattr(usage, "input_tokens", 0) or 0,
            "output_tokens": getattr(usage, "output_tokens", 0) or 0,
        }

    yield events.recap_done()
