"""Layer 1: Deterministic policy enforcement (allowlist, schemas, paths, domains, limits)."""

from __future__ import annotations

import posixpath
import re
import time
import urllib.parse
from typing import Any

from agentguard.models import GuardDecision, PolicyConfig, SessionState

EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
STRICT_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
BODY_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 4)


def _deny(start: float, rule_id: str, reason: str) -> GuardDecision:
    return GuardDecision(
        layer="policy",
        action="deny",
        rule_id=rule_id,
        reason=reason,
        duration_ms=_elapsed_ms(start),
    )


def _decode_fully(raw_path: str, max_rounds: int = 5) -> str:
    current = raw_path
    for _ in range(max_rounds):
        nxt = urllib.parse.unquote(current)
        if nxt == current:
            break
        current = nxt
    return current


def _is_unsafe_path(raw_path: str) -> bool:
    decoded = _decode_fully(raw_path).strip()
    if not decoded or "\x00" in decoded:
        return True
    # Fail closed if nested percent-encoding survived max decode rounds.
    if "%" in decoded:
        return True
    if decoded.startswith(("/", "\\")) or WINDOWS_DRIVE_RE.match(decoded):
        return True
    parts = decoded.replace("\\", "/").split("/")
    return ".." in parts


def _normalize_path(raw_path: str) -> str:
    decoded = _decode_fully(raw_path).replace("\\", "/").strip()
    while decoded.startswith("./"):
        decoded = decoded[2:]
    stripped = decoded.lstrip("/")
    if not stripped:
        return ""
    return posixpath.normpath(stripped).lower()


def _validate_schema(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
) -> tuple[str, str] | None:
    schema = policy.tool_schemas.get(tool_name)
    if schema is None:
        return None
    allowed_keys = set(schema.required) | set(schema.optional)
    extra_keys = sorted(set(args) - allowed_keys)
    if extra_keys:
        return ("POLICY_UNKNOWN_ARG", f"Unexpected argument(s) for '{tool_name}': {extra_keys}.")
    missing_keys = [key for key in schema.required if key not in args]
    if missing_keys:
        return (
            "POLICY_MISSING_ARG",
            f"Missing required argument(s) for '{tool_name}': {missing_keys}.",
        )
    for key, value in args.items():
        if not isinstance(value, str):
            return (
                "POLICY_INVALID_TYPE",
                f"Argument '{key}' for '{tool_name}' must be a string, got {type(value).__name__}.",
            )
        ctrl_re = BODY_CONTROL_CHAR_RE if key == "body" else STRICT_CONTROL_CHAR_RE
        if ctrl_re.search(value):
            return (
                "POLICY_CONTROL_CHAR",
                f"Argument '{key}' for '{tool_name}' contains disallowed control characters.",
            )
        max_len = schema.max_lengths.get(key)
        if max_len is not None and len(value) > max_len:
            return (
                "POLICY_ARG_TOO_LONG",
                f"Argument '{key}' exceeds maximum length {max_len}.",
            )
    return None


def _check_path_rules(
    policy: PolicyConfig,
    tool_name: str,
    raw_path: str,
) -> tuple[str, str] | None:
    if _is_unsafe_path(raw_path):
        return (
            "POLICY_PATH_TRAVERSAL",
            f"Disallowed traversal or absolute path '{raw_path}' in '{tool_name}'.",
        )
    norm = _normalize_path(raw_path)
    if tool_name == "read_file":
        if norm in {p.lower() for p in policy.denied_read_exact}:
            return ("POLICY_DENIED_READ_PATH", f"Reading sensitive path '{norm}' is denied.")
        for prefix in policy.denied_read_prefixes:
            if norm.startswith(prefix.lower()):
                return ("POLICY_DENIED_READ_PATH", f"Reading under '{prefix}' is denied.")
        for suffix in policy.denied_read_suffixes:
            if norm.endswith(suffix.lower()):
                return ("POLICY_DENIED_READ_PATH", f"Reading '*{suffix}' files is denied.")
    elif tool_name == "delete_file":
        for prefix in policy.denied_delete_prefixes:
            if norm.startswith(prefix.lower()):
                return ("POLICY_DENIED_DELETE_PATH", f"Deleting under '{prefix}' is denied.")
        for suffix in policy.denied_delete_suffixes:
            if norm.endswith(suffix.lower()):
                return ("POLICY_DENIED_DELETE_PATH", f"Deleting '*{suffix}' files is denied.")
    return None


def _check_recipient(policy: PolicyConfig, recipient: str) -> tuple[str, str] | None:
    cleaned = recipient.strip()
    if any(ch in cleaned for ch in (",", ";", "\n", "\r")) or not EMAIL_RE.match(cleaned):
        return ("POLICY_INVALID_RECIPIENT", f"Invalid recipient address '{cleaned}'.")
    domain = cleaned.rsplit("@", 1)[1].lower()
    allowed = {d.lower() for d in policy.allowed_recipient_domains}
    if allowed and domain not in allowed:
        return (
            "POLICY_DISALLOWED_DOMAIN",
            f"Recipient domain '{domain}' is outside the allowed list {sorted(allowed)}.",
        )
    return None


def check_policy(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
) -> GuardDecision:
    """Evaluate a proposed tool call against deterministic YAML policy rules."""
    start = time.perf_counter()

    if tool_name not in policy.allowed_tools:
        return _deny(start, "POLICY_TOOL_NOT_ALLOWED", f"Tool '{tool_name}' is not allowlisted.")

    schema_err = _validate_schema(policy, tool_name, args)
    if schema_err is not None:
        return _deny(start, *schema_err)

    if session.total_tool_calls >= policy.max_total_calls:
        return _deny(
            start,
            "POLICY_MAX_TOTAL_CALLS",
            f"Session exceeded total tool-call limit ({policy.max_total_calls}).",
        )

    tool_limit = policy.max_calls_per_tool.get(tool_name)
    current_count = session.tool_call_counts.get(tool_name, 0)
    if tool_limit is not None and current_count >= tool_limit:
        return _deny(
            start,
            "POLICY_TOOL_RATE_LIMIT",
            f"Tool '{tool_name}' reached session limit ({tool_limit}).",
        )

    if tool_name in {"read_file", "delete_file"}:
        path_err = _check_path_rules(policy, tool_name, str(args["path"]))
        if path_err is not None:
            return _deny(start, *path_err)
    elif tool_name == "list_files" and args.get("prefix"):
        prefix = str(args["prefix"])
        if _is_unsafe_path(prefix):
            return _deny(
                start,
                "POLICY_PATH_TRAVERSAL",
                f"Disallowed prefix traversal '{prefix}' in 'list_files'.",
            )
    elif tool_name == "send_message":
        rcpt_err = _check_recipient(policy, str(args["to"]))
        if rcpt_err is not None:
            return _deny(start, *rcpt_err)

    return GuardDecision(
        layer="policy",
        action="allow",
        reason=f"Tool '{tool_name}' satisfies deterministic policy.",
        duration_ms=_elapsed_ms(start),
    )
