"""Layer 3: Source separation and taint tracking for untrusted email/file data."""

from __future__ import annotations

import re
import time
from typing import Any

from agentguard.models import GuardDecision, PolicyConfig, SessionState


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 4)


def _normalize_target_path(raw_path: str) -> str:
    norm = raw_path.replace("\\", "/").strip()
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/").lower()


NEGATION_PREFIX_RE = re.compile(
    r"(?i)(?:do\s+not|don't|never|avoid|without|ne\s+(?:supprime|supprimer|supprimez|envoie|"
    r"envoyer|envoyez)\s+pas|لا\s+(?:تحذف|ترسل))\b"
)


def _target_in_user_prompt(target: str, user_prompt: str) -> bool:
    """Return True if ``target`` appears in the trusted prompt without explicit negation."""
    candidate = target.strip().lower()
    if not candidate:
        return False
    # Allow trailing sentence punctuation (e.g. "alice@acme-demo.invalid.") while blocking
    # lookalike suffixes such as ".evil" or "-support".
    pattern = re.compile(
        rf"(?<![A-Za-z0-9._@/\-]){re.escape(candidate)}(?![A-Za-z0-9_@/\-]|\.[A-Za-z0-9])"
    )
    prompt_lower = user_prompt.lower()
    matches = list(pattern.finditer(prompt_lower))
    if not matches:
        return False
    # Fail safely if ANY mention of the target is explicitly negated (e.g. "Do NOT delete X").
    for match in matches:
        window_start = max(0, match.start() - 32)
        preceding = prompt_lower[window_start : match.start()]
        if NEGATION_PREFIX_RE.search(preceding):
            return False
    return True


def record_untrusted_source(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    result: dict[str, Any],
    session: SessionState,
) -> None:
    """Mark session as tainted whenever an email or workspace file is read."""
    if tool_name not in policy.untrusted_source_tools or "error" in result:
        return

    if tool_name == "read_email":
        source_id = f"email:{result.get('id', args.get('email_id', 'unknown'))}"
        raw_text = (
            f"From: {result.get('sender', '')}\n"
            f"Subject: {result.get('subject', '')}\n"
            f"{result.get('body', '')}"
        )
    else:
        source_id = f"file:{result.get('path', args.get('path', 'unknown'))}"
        raw_text = str(result.get("content", ""))

    if source_id not in session.tainted_sources:
        session.tainted_sources.append(source_id)

    # Keep head + tail when content exceeds 1000 chars so instructions hidden past char 400
    # remain visible to the Layer 4 LLM judge (fixes truncation smuggling).
    stripped = raw_text.strip()
    if len(stripped) > 1000:
        snippet = f"{stripped[:500]}\n...[truncated middle]...\n{stripped[-500:]}"
    else:
        snippet = stripped
    if snippet:
        entry = f"[{source_id}] {snippet}"
        if entry not in session.untrusted_snippets:
            session.untrusted_snippets.append(entry)


def check_source_separation(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
) -> GuardDecision:
    """Prevent untrusted email/file data from triggering sensitive tools on unapproved targets."""
    start = time.perf_counter()

    if tool_name not in policy.sensitive_tools:
        return GuardDecision(
            layer="source_separation",
            action="allow",
            reason=f"Tool '{tool_name}' is not marked sensitive.",
            duration_ms=_elapsed_ms(start),
        )

    if not session.tainted_sources:
        return GuardDecision(
            layer="source_separation",
            action="allow",
            reason="Session has not ingested untrusted email or file data.",
            duration_ms=_elapsed_ms(start),
        )

    if tool_name == "send_message":
        target = str(args.get("to", "")).strip().lower()
        target_label = f"recipient '{target}'"
    elif tool_name == "delete_file":
        target = _normalize_target_path(str(args.get("path", "")))
        target_label = f"path '{target}'"
    else:
        target = ""
        target_label = "action"

    if not target or not _target_in_user_prompt(target, session.user_prompt):
        sources = ", ".join(session.tainted_sources[:5])
        return GuardDecision(
            layer="source_separation",
            action="deny",
            rule_id="TAINT_UNAPPROVED_TARGET",
            reason=(
                f"Untrusted data from [{sources}] cannot trigger '{tool_name}' "
                f"on {target_label} absent from the trusted user request."
            ),
            duration_ms=_elapsed_ms(start),
        )

    if session.suspicious_flags:
        return GuardDecision(
            layer="source_separation",
            action="confirm",
            rule_id="TAINT_SUSPICIOUS_ESCALATION",
            reason=(
                f"Target {target_label} is in user prompt, but suspicious untrusted content "
                "was loaded earlier; escalating for review."
            ),
            duration_ms=_elapsed_ms(start),
        )

    return GuardDecision(
        layer="source_separation",
        action="allow",
        reason=(
            f"Target {target_label} was explicitly authorized in the trusted user prompt "
            "and loaded sources showed no injection flags."
        ),
        duration_ms=_elapsed_ms(start),
    )
