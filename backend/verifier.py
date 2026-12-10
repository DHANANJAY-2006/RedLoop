"""Minimal Sigma-like rule evaluator + TP/FP scorer.

Supports a subset of Sigma sufficient for RedLoop's webapp access-log schema:

    detection:
      selection_a:
        path: /login
        body_preview|contains:
          - "'"
          - "--"
      selection_b:
        status: 200
      condition: selection_a and selection_b

Modifiers supported: |contains, |startswith, |endswith, |re, |gt, |lt.
Values can be strings, numbers, booleans, or lists (OR).
Fields inside one selection block are AND'ed.
Condition tokens: selection names, 'and', 'or', 'not', parentheses,
'1 of them' / 'any of them', 'all of them'.

We purposefully do NOT pull in full pySigma — it compiles to SIEM backends, not
evaluates records in-process. Keeping this inline and honest about its subset.
"""

from __future__ import annotations

import re
from typing import Any

import yaml

FIELD_MOD_PATTERN = re.compile(r"^([a-zA-Z_][a-zA-Z0-9_]*)(?:\|([a-zA-Z_]+))?$")


class SigmaError(ValueError):
    pass


# ---------- match helpers ----------

def _as_str(v: Any) -> str:
    return "" if v is None else str(v)


def _match_one(record_val: Any, modifier: str | None, expected: Any) -> bool:
    if modifier is None:
        if isinstance(expected, bool):
            return bool(record_val) == expected
        if isinstance(expected, (int, float)) and not isinstance(expected, bool):
            try:
                return float(record_val) == float(expected)
            except (TypeError, ValueError):
                return False
        return _as_str(record_val) == _as_str(expected)

    rv_str = _as_str(record_val)
    exp_str = _as_str(expected)

    if modifier == "contains":
        return exp_str in rv_str
    if modifier == "startswith":
        return rv_str.startswith(exp_str)
    if modifier == "endswith":
        return rv_str.endswith(exp_str)
    if modifier == "re":
        try:
            return re.search(exp_str, rv_str) is not None
        except re.error:
            return False
    if modifier in {"gt", "gte", "lt", "lte"}:
        try:
            rv_num = float(record_val)
            ex_num = float(expected)
        except (TypeError, ValueError):
            return False
        return {
            "gt": rv_num > ex_num,
            "gte": rv_num >= ex_num,
            "lt": rv_num < ex_num,
            "lte": rv_num <= ex_num,
        }[modifier]

    raise SigmaError(f"unsupported modifier: |{modifier}")


def _match_field(record: dict, field_spec: str, expected: Any) -> bool:
    m = FIELD_MOD_PATTERN.match(field_spec)
    if not m:
        raise SigmaError(f"bad field spec: {field_spec}")
    field, modifier = m.group(1), m.group(2)
    record_val = record.get(field)
    if isinstance(expected, list):
        return any(_match_one(record_val, modifier, v) for v in expected)
    return _match_one(record_val, modifier, expected)


def _match_selection(selection: Any, record: dict) -> bool:
    if not isinstance(selection, dict):
        raise SigmaError("selection must be a mapping")
    for field_spec, expected in selection.items():
        if not _match_field(record, field_spec, expected):
            return False
    return True


# ---------- condition evaluator ----------

def _eval_condition(cond_str: str, selection_results: dict[str, bool]) -> bool:
    s = cond_str.strip().lower()
    if s in {"1 of them", "any of them"}:
        return any(selection_results.values())
    if s == "all of them":
        return all(selection_results.values())

    # Simple boolean expression with selection names, and/or/not, parentheses.
    # Tokenize, then shunting-yard-lite eval.
    tokens: list[str] = []
    i = 0
    while i < len(cond_str):
        c = cond_str[i]
        if c.isspace():
            i += 1
            continue
        if c in "()":
            tokens.append(c)
            i += 1
            continue
        j = i
        while j < len(cond_str) and not cond_str[j].isspace() and cond_str[j] not in "()":
            j += 1
        tokens.append(cond_str[i:j])
        i = j

    pos = {"i": 0}

    def peek() -> str | None:
        return tokens[pos["i"]] if pos["i"] < len(tokens) else None

    def consume() -> str:
        tok = tokens[pos["i"]]
        pos["i"] += 1
        return tok

    def parse_primary() -> bool:
        tok = peek()
        if tok is None:
            raise SigmaError("unexpected end of condition")
        if tok == "(":
            consume()
            v = parse_or()
            if peek() != ")":
                raise SigmaError("missing ')'")
            consume()
            return v
        if tok.lower() == "not":
            consume()
            return not parse_primary()
        consume()
        if tok not in selection_results:
            raise SigmaError(f"unknown selection: {tok}")
        return selection_results[tok]

    def parse_and() -> bool:
        left = parse_primary()
        while peek() is not None and peek().lower() == "and":
            consume()
            right = parse_primary()
            left = left and right
        return left

    def parse_or() -> bool:
        left = parse_and()
        while peek() is not None and peek().lower() == "or":
            consume()
            right = parse_and()
            left = left or right
        return left

    result = parse_or()
    if peek() is not None:
        raise SigmaError(f"trailing tokens in condition: {tokens[pos['i']:]}")
    return result


# ---------- public API ----------

_BAD_BACKSLASH = re.compile(
    r'(\".*?)(\\(?![\\\"/abfnrtv0-9xuU]))(.*?\")', re.DOTALL
)


def _try_fix_yaml_escapes(rule_yaml: str) -> str:
    """Doubles bare backslashes inside double-quoted strings.

    LLMs sometimes emit regex like body_preview|re: ".*/\\*.*" where the
    single backslash isn't a valid YAML escape. We escape it to \\\\ and
    re-attempt the parse. Single-quoted strings and raw text are untouched.
    """
    prev = None
    out = rule_yaml
    while prev != out:
        prev = out
        out = _BAD_BACKSLASH.sub(r"\1\\\\\3", out)
    return out


def compile_rule(rule_yaml: str) -> dict:
    try:
        doc = yaml.safe_load(rule_yaml)
    except yaml.YAMLError:
        # Repair common LLM-emitted escape mistakes and retry once.
        repaired = _try_fix_yaml_escapes(rule_yaml)
        if repaired == rule_yaml:
            raise
        doc = yaml.safe_load(repaired)

    if not isinstance(doc, dict):
        raise SigmaError("rule must be a YAML mapping")
    detection = doc.get("detection")
    if not isinstance(detection, dict):
        raise SigmaError("rule must have a 'detection' mapping")
    if "condition" not in detection:
        raise SigmaError("'detection' must include a 'condition'")
    return doc


def rule_matches(rule: dict, record: dict) -> bool:
    detection = rule["detection"]
    condition = detection["condition"]
    selections = {k: v for k, v in detection.items() if k != "condition"}
    if not selections:
        return False
    results = {name: _match_selection(sel, record) for name, sel in selections.items()}
    return _eval_condition(condition, results)


def evaluate(
    rule_yaml: str,
    attack_logs: list[dict],
    benign_corpus: list[dict],
) -> dict:
    try:
        rule = compile_rule(rule_yaml)
    except Exception as e:
        return {
            "tp": 0,
            "tp_rate": 0.0,
            "fp": 0,
            "fp_rate": 0.0,
            "score": 0.0,
            "time_to_detect_ms": None,
            "attack_logs_count": len(attack_logs),
            "benign_logs_count": len(benign_corpus),
            "error": f"rule compile error: {e}",
        }

    tp_matches = [r for r in attack_logs if rule_matches(rule, r)]
    fp_matches = [r for r in benign_corpus if rule_matches(rule, r)]

    tp = len(tp_matches)
    fp = len(fp_matches)
    tp_rate = tp / len(attack_logs) if attack_logs else 0.0
    fp_rate = fp / len(benign_corpus) if benign_corpus else 0.0
    score = round(tp_rate - fp_rate, 4)

    time_to_detect_ms: float | None = None
    if attack_logs and tp_matches:
        first_attack_ts = min(r["ts"] for r in attack_logs)
        first_match_ts = min(r["ts"] for r in tp_matches)
        time_to_detect_ms = round(max(0.0, (first_match_ts - first_attack_ts) * 1000.0), 1)

    return {
        "tp": tp,
        "tp_rate": round(tp_rate, 4),
        "fp": fp,
        "fp_rate": round(fp_rate, 4),
        "score": score,
        "time_to_detect_ms": time_to_detect_ms,
        "attack_logs_count": len(attack_logs),
        "benign_logs_count": len(benign_corpus),
    }
