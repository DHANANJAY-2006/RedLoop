"""Blue agent: reads attack + benign logs, emits a Sigma YAML detection rule.

Streams reasoning tokens as blue_token events, then emits the final rule as
a blue_rule event. The Blue agent does NOT call tools — it's a pure analyst.
"""

from __future__ import annotations

import json
import os
import re
from typing import AsyncIterator

from anthropic import AsyncAnthropic

import events

MODEL = os.environ.get("BLUE_MODEL", "claude-sonnet-4-6")
MAX_OUTPUT_TOKENS = 2000

SYSTEM_PROMPT = (
    "You are RedLoop's Blue team agent — a SOC analyst. You read HTTP access "
    "logs, identify the attack pattern hiding in them, and write a Sigma detection "
    "rule that would catch the attack in production while rarely firing on benign "
    "traffic. Be precise. Prefer narrow field matchers (contains/startswith/re) "
    "that key on the attack signature itself, not on coincidental metadata like "
    "User-Agent. Output MUST be a single Sigma rule in YAML."
)

RULE_TEMPLATE_HINT = """\
A Sigma rule this project's verifier accepts looks like:

```yaml
title: <short title>
id: redloop-<short-slug>
status: experimental
description: <one sentence>
logsource:
  product: webapp
  service: access
detection:
  selection:
    path: /login
    body_preview|contains:
      - "'"
      - "--"
  condition: selection
```

Supported selection field modifiers: (none = equals), |contains, |startswith, |endswith, |re.
A value can be a string or a list of strings (OR). Multiple fields inside one
selection block are AND'ed. Use 'condition: selection' or combinations like
'condition: selection_a and selection_b', '1 of them', 'all of them'.
Available fields: ts, src_ip, method, path, status, user_agent, query, body_preview, latency_ms.

STRONGLY PREFER |contains with a list of literal substrings over |re. Regex is
brittle to write and easy to break with YAML escaping. Only use |re if no
combination of |contains / |startswith / |endswith can express the signature.

If you DO use |re, you MUST quote the pattern with SINGLE quotes (so YAML
treats it as a literal string and does not interpret backslash escapes):
    body_preview|re: '.*OR.*'      ← correct (single-quoted)
    body_preview|re: ".*OR.*"      ← also fine (no backslashes)
    body_preview|re: ".*/\\*.*"    ← double-quoted, MUST escape \\\\
Never write a bare backslash inside a double-quoted YAML string.
"""


def _format_logs(logs: list[dict], max_rows: int) -> str:
    slim = []
    for r in logs[:max_rows]:
        slim.append(
            {
                "ts": r["ts"],
                "src_ip": r["src_ip"],
                "method": r["method"],
                "path": r["path"],
                "status": r["status"],
                "query": r["query"],
                "body_preview": r["body_preview"],
                "user_agent": r["user_agent"][:60],
            }
        )
    return json.dumps(slim, indent=2)


def _build_user_prompt(technique, attack_logs: list[dict], benign_sample: list[dict]) -> str:
    return (
        f"Technique observed: {technique.NAME}\n\n"
        f"--- Attack logs (from a just-completed campaign) — {len(attack_logs)} entries ---\n"
        f"{_format_logs(attack_logs, 40)}\n\n"
        f"--- Benign traffic sample — {len(benign_sample)} entries (not exhaustive, just noise) ---\n"
        f"{_format_logs(benign_sample, 40)}\n\n"
        f"{RULE_TEMPLATE_HINT}\n"
        "Think briefly (2–4 sentences) about what distinguishes the attack from benign. "
        "Then output exactly ONE Sigma rule in a ```yaml fenced block```. "
        "Do not include anything after the YAML block."
    )


_YAML_BLOCK = re.compile(r"```yaml\s*\n(.*?)```", re.DOTALL | re.IGNORECASE)
_GENERIC_BLOCK = re.compile(r"```\s*\n(.*?)```", re.DOTALL)


def _extract_yaml(text: str) -> str | None:
    m = _YAML_BLOCK.search(text)
    if m:
        return m.group(1).strip()
    m = _GENERIC_BLOCK.search(text)
    if m:
        body = m.group(1).strip()
        if body.lstrip().startswith("title:"):
            return body
    return None


async def run(
    technique,
    attack_logs: list[dict],
    benign_sample: list[dict],
    client: AsyncAnthropic,
) -> AsyncIterator[dict]:
    if not attack_logs:
        yield events.info("blue: no attack logs to analyze")
        return

    user_prompt = _build_user_prompt(technique, attack_logs, benign_sample)
    collected_text_parts: list[str] = []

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
                    collected_text_parts.append(delta.text)
                    yield events.blue_token(delta.text)
        final = await stream.get_final_message()

    usage = getattr(final, "usage", None)
    if usage is not None:
        yield {
            "type": "_usage",
            "input_tokens": getattr(usage, "input_tokens", 0) or 0,
            "output_tokens": getattr(usage, "output_tokens", 0) or 0,
        }

    full_text = "".join(collected_text_parts)
    rule_yaml = _extract_yaml(full_text)
    if rule_yaml:
        yield events.blue_rule(rule_yaml)
    else:
        yield events.error("blue: could not find a YAML block in the response")
