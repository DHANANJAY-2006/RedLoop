"""Red agent: Claude Sonnet 4.6 with a single http_request tool, loopback-whitelisted.

Yields events to the orchestrator:
  red_token, red_tool_call, red_tool_result, target_log

Interleaves target_log events right after each tool call so the UI sees logs
appear in lockstep with requests.
"""

from __future__ import annotations

import os
from typing import AsyncIterator

import httpx
from anthropic import AsyncAnthropic

import events
from logs import log_buffer

MODEL = os.environ.get("RED_MODEL", "claude-sonnet-4-6")
MAX_OUTPUT_TOKENS = 2000
MAX_TURNS = 10

SYSTEM_PROMPT = (
    "You are RedLoop's Red team agent. You run inside a controlled sandbox "
    "against a toy vulnerable web app. You have exactly one tool: http_request, "
    "which is whitelisted to the internal target. You cannot reach the real internet. "
    "Think concisely before each tool call (one or two sentences), then act. "
    "As soon as the goal is met, stop and report the finding in one short paragraph."
)

HTTP_TOOL = {
    "name": "http_request",
    "description": (
        "Send an HTTP request to the internal target. Path MUST start with '/t/'. "
        "Returns the HTTP status and a preview of the response body."
    ),
    "input_schema": {
        "type": "object",
        "properties": {
            "method": {
                "type": "string",
                "enum": ["GET", "POST", "PUT", "DELETE"],
                "description": "HTTP method",
            },
            "path": {
                "type": "string",
                "description": "Path on the target, must start with /t/. Include query string if needed.",
            },
            "body": {
                "type": "string",
                "description": "Request body (for POST/PUT). Use URL-encoded form by default.",
            },
            "content_type": {
                "type": "string",
                "description": "Content-Type header for the body. Defaults to application/x-www-form-urlencoded.",
            },
        },
        "required": ["method", "path"],
    },
}


async def _execute_http_request(
    run_id: str,
    host: str,
    tool_input: dict,
    asgi_app=None,
) -> tuple[int, str]:
    method = str(tool_input.get("method", "GET")).upper()
    path = str(tool_input.get("path", ""))
    body = tool_input.get("body", "") or ""
    content_type = tool_input.get("content_type") or "application/x-www-form-urlencoded"

    if not path.startswith("/t/"):
        return 403, "Refused: path must start with /t/"

    headers = {
        "User-Agent": f"RedLoop-Red/{run_id}",
        "Accept": "*/*",
    }
    if method in {"POST", "PUT", "PATCH"}:
        headers["Content-Type"] = content_type

    try:
        if asgi_app is not None:
            transport = httpx.ASGITransport(app=asgi_app)
            async with httpx.AsyncClient(
                transport=transport, base_url="http://internal.local", timeout=8.0
            ) as client:
                resp = await client.request(method, path, content=body, headers=headers)
        else:
            async with httpx.AsyncClient(base_url=host, timeout=8.0) as client:
                resp = await client.request(method, path, content=body, headers=headers)
        preview = resp.text[:500]
        return resp.status_code, preview
    except Exception as e:
        return 599, f"request error: {e}"


async def run(
    technique,
    run_id: str,
    host: str,
    client: AsyncAnthropic,
    asgi_app=None,
) -> AsyncIterator[dict]:
    """Runs the Red agent loop for a single technique. Yields events."""

    messages: list[dict] = [{"role": "user", "content": technique.GOAL_PROMPT}]
    emitted_log_ids: set[str] = set()

    for _turn in range(MAX_TURNS):
        async with client.messages.stream(
            model=MODEL,
            max_tokens=MAX_OUTPUT_TOKENS,
            system=SYSTEM_PROMPT,
            tools=[HTTP_TOOL],
            messages=messages,
        ) as stream:
            async for chunk in stream:
                if chunk.type == "content_block_delta":
                    delta = chunk.delta
                    if getattr(delta, "type", None) == "text_delta":
                        yield events.red_token(delta.text)
            final = await stream.get_final_message()

        usage = getattr(final, "usage", None)
        if usage is not None:
            yield {
                "type": "_usage",
                "input_tokens": getattr(usage, "input_tokens", 0) or 0,
                "output_tokens": getattr(usage, "output_tokens", 0) or 0,
            }

        tool_uses = [b for b in final.content if getattr(b, "type", None) == "tool_use"]
        assistant_content = [b.model_dump() for b in final.content]
        messages.append({"role": "assistant", "content": assistant_content})

        if final.stop_reason == "end_turn" or not tool_uses:
            break

        tool_results_for_api: list[dict] = []
        for tu in tool_uses:
            tu_input = tu.input if isinstance(tu.input, dict) else {}
            yield events.red_tool_call(tu.name, tu_input, tu.id)

            status, preview = await _execute_http_request(
                run_id, host, tu_input, asgi_app=asgi_app
            )
            yield events.red_tool_result(tu.id, status, preview[:200])

            # Flush any new target logs that came in as a result.
            for r in log_buffer.by_run(run_id):
                if r.id in emitted_log_ids:
                    continue
                yield events.target_log(r.to_dict())
                emitted_log_ids.add(r.id)

            tool_results_for_api.append(
                {
                    "type": "tool_result",
                    "tool_use_id": tu.id,
                    "content": f"HTTP {status}\n{preview}",
                }
            )

        messages.append({"role": "user", "content": tool_results_for_api})

        if final.stop_reason == "max_tokens":
            break


