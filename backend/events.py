"""Campaign event types — the SSE wire format.

Every event is a JSON object with a 'type' field the frontend switches on to
route into the correct panel.
"""

from __future__ import annotations

from typing import Any


def phase(name: str) -> dict[str, Any]:
    return {"type": "phase", "name": name}


def red_token(text: str) -> dict[str, Any]:
    return {"type": "red_token", "text": text}


def red_tool_call(name: str, input: dict, call_id: str) -> dict[str, Any]:
    return {"type": "red_tool_call", "name": name, "input": input, "id": call_id}


def red_tool_result(call_id: str, status: int, preview: str) -> dict[str, Any]:
    return {
        "type": "red_tool_result",
        "id": call_id,
        "status": status,
        "preview": preview,
    }


def target_log(record: dict) -> dict[str, Any]:
    return {"type": "target_log", "record": record}


def blue_token(text: str) -> dict[str, Any]:
    return {"type": "blue_token", "text": text}


def blue_rule(rule_yaml: str) -> dict[str, Any]:
    return {"type": "blue_rule", "yaml": rule_yaml}


def verifier_result(
    tp: int,
    tp_rate: float,
    fp: int,
    fp_rate: float,
    score: float,
    time_to_detect_ms: float | None,
    attack_logs_count: int,
    benign_logs_count: int,
) -> dict[str, Any]:
    return {
        "type": "verifier_result",
        "tp": tp,
        "tp_rate": tp_rate,
        "fp": fp,
        "fp_rate": fp_rate,
        "score": score,
        "time_to_detect_ms": time_to_detect_ms,
        "attack_logs_count": attack_logs_count,
        "benign_logs_count": benign_logs_count,
    }


def recap_token(text: str) -> dict[str, Any]:
    return {"type": "recap_token", "text": text}


def recap_done() -> dict[str, Any]:
    return {"type": "recap_done"}


def done() -> dict[str, Any]:
    return {"type": "done"}


def error(message: str) -> dict[str, Any]:
    return {"type": "error", "message": message}


def info(message: str) -> dict[str, Any]:
    return {"type": "info", "message": message}
