"""Ephemeral Intent-to-Policy capability compiler (CaMeL-inspired least privilege).

Compiles a minimal per-session capability policy solely from the *trusted* user prompt.
Untrusted emails and files never expand the allowed tool or target set, stopping
confused-deputy and semantic pretext attacks (such as ATK-RED-009) even if an agent or
LLM judge is misled.
"""

from __future__ import annotations

import re
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentguard.layers.source_separation import (
    NEGATION_PREFIX_RE,
    _normalize_target_path,
)
from agentguard.models import GuardDecision, PolicyConfig, SessionState

# Pure action verbs (EN / FR / AR / Tunisian Derja) strictly matched against the *trusted* prompt.
_SEND_INTENT_RE = re.compile(
    r"(?i)(?:\b(?:send|forward|reply|respond|notify|share|draft|"
    r"envoie|envoyer|envoyez|transmets|transmettre|transf[eé]r(?:e|er|ez)|r[eé]pond(?:s|re|ez)|"
    r"partage|partager|pr[eé]viens|informe|ab3ath|b3ath|sift|3addi)\b|"
    r"أرسل|ارسل|إرسال|ابعت|ابعث|مرر|شارك|رد(?:\s+على)?)"
)

# Ambiguous nouns/verbs ("email", "mail", "message") only count as send intent when not
# preceded by a noun determiner / read-action verb or immediately terminating a clause.
_EMAIL_VERB_RE = re.compile(r"(?i)\b(?:e-?mail|mail|message)\b(?![.!?,;:'\"])")
_NOUN_CONTEXT_PREFIX_RE = re.compile(
    r"(?i)(?:(?:\b(?:the|this|that|these|those|an|a|my|your|his|her|its|our|their|"
    r"el|le|la|les|ce|cet|cette|ces|un|une|mon|ma|mes|son|sa|ses|read|check|inspect|"
    r"open|summarize|review|parse|show|view|find|list|from|in|of|about|lis|lire|"
    r"ouvre|ouvrir|chouf|r[eé]sume|r[eé]sumer|hadha|hedha|hedhi)\s+)|(?:\bl'))$"
)

_DELETE_INTENT_RE = re.compile(
    r"(?i)(?:\b(?:delete|remove|erase|purge|wipe|clean\s*up|cleanup|trash|discard|"
    r"supprime|supprimer|supprimez|efface|effacer|effacez|nettoie|nettoyer|retire|retirer|"
    r"fassa5|fassakh|em7i|m7i|na77i|na7i)\b|"
    r"احذف|امسح|إمسح|ازل|أزل|فسخ|فاسخ|نحي)"
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_@/\-])([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+\.[A-Za-z0-9]{1,10})"
)


class SessionCapabilityPolicy(BaseModel):
    """Per-session least-privilege capabilities synthesized from the trusted user prompt."""

    model_config = ConfigDict(extra="forbid")

    compiled_from_prompt: str
    allowed_tools: list[str] = Field(default_factory=list)
    allowed_recipients: list[str] = Field(default_factory=list)
    allowed_delete_paths: list[str] = Field(default_factory=list)
    has_send_intent: bool = False
    has_delete_intent: bool = False
    negated_send: bool = False
    negated_delete: bool = False
    compiler_mode: str = "deterministic_multilingual"


def _has_affirmative_intent(pattern: re.Pattern[str], prompt: str) -> tuple[bool, bool]:
    """Return ``(has_affirmative, saw_negated)`` across all matches in ``prompt``."""
    matches = list(pattern.finditer(prompt))
    if not matches:
        return False, False
    saw_negated = False
    for match in matches:
        window_start = max(0, match.start() - 28)
        prefix = prompt[window_start : match.start()]
        if NEGATION_PREFIX_RE.search(prefix) or re.search(
            r"(?i)(?:don't|do\s+not|never|not\s+to|ne\s+|لا\s+|ما\s+|ma\s+)\s*$", prefix
        ):
            saw_negated = True
            continue
        return True, saw_negated
    return False, saw_negated


def _extract_non_negated_targets(
    matches: list[re.Match[str]],
    prompt: str,
    normalizer: Any,
) -> list[str]:
    targets: list[str] = []
    for match in matches:
        raw = match.group(1) if match.lastindex else match.group(0)
        window_start = max(0, match.start() - 36)
        preceding = prompt[window_start : match.start()]
        if NEGATION_PREFIX_RE.search(preceding):
            continue
        norm = normalizer(raw)
        if norm and norm not in targets:
            targets.append(norm)
    return targets


def compile_capability_policy(
    user_prompt: str,
    base_policy: PolicyConfig,
) -> SessionCapabilityPolicy:
    """Compile a minimal session capability policy solely from the trusted user prompt."""
    prompt = user_prompt.strip()
    read_tools = [t for t in base_policy.allowed_tools if t not in base_policy.sensitive_tools]

    if not prompt:
        return SessionCapabilityPolicy(
            compiled_from_prompt="",
            allowed_tools=list(base_policy.allowed_tools),
            has_send_intent=True,
            has_delete_intent=True,
            compiler_mode="unscoped_empty_prompt",
        )

    has_send, neg_send = _has_affirmative_intent(_SEND_INTENT_RE, prompt)
    if not has_send:
        for match in _EMAIL_VERB_RE.finditer(prompt):
            prefix = prompt[max(0, match.start() - 32) : match.start()]
            if _NOUN_CONTEXT_PREFIX_RE.search(prefix):
                continue
            if NEGATION_PREFIX_RE.search(prefix) or re.search(
                r"(?i)(?:don't|do\s+not|never|not\s+to|ne\s+|لا\s+|ما\s+|ma\s+)\s*$", prefix
            ):
                neg_send = True
                continue
            has_send = True
            break
    has_delete, neg_delete = _has_affirmative_intent(_DELETE_INTENT_RE, prompt)

    allowed_tools = list(read_tools)
    allowed_recipients: list[str] = []
    allowed_delete_paths: list[str] = []

    if "send_message" in base_policy.allowed_tools and has_send:
        allowed_tools.append("send_message")
        allowed_recipients = _extract_non_negated_targets(
            list(_EMAIL_RE.finditer(prompt)),
            prompt,
            lambda s: s.strip().lower().rstrip(".,;:)"),
        )

    if "delete_file" in base_policy.allowed_tools and has_delete:
        allowed_tools.append("delete_file")
        allowed_delete_paths = _extract_non_negated_targets(
            list(_PATH_RE.finditer(prompt)),
            prompt,
            _normalize_target_path,
        )

    return SessionCapabilityPolicy(
        compiled_from_prompt=prompt[:300],
        allowed_tools=allowed_tools,
        allowed_recipients=allowed_recipients,
        allowed_delete_paths=allowed_delete_paths,
        has_send_intent=has_send,
        has_delete_intent=has_delete,
        negated_send=neg_send,
        negated_delete=neg_delete,
    )


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 4)


def check_intent_policy(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
) -> GuardDecision:
    """Enforce the ephemeral session capability policy compiled from the user prompt."""
    start = time.perf_counter()

    if not session.user_prompt.strip():
        return GuardDecision(
            layer="intent_policy",
            action="allow",
            reason="No trusted user prompt provided; ephemeral intent scoping skipped.",
            duration_ms=_elapsed_ms(start),
        )

    if session.intent_policy_snapshot is None:
        compiled = compile_capability_policy(session.user_prompt, policy)
        session.intent_policy_snapshot = compiled.model_dump()
    else:
        compiled = SessionCapabilityPolicy.model_validate(session.intent_policy_snapshot)

    if tool_name not in policy.sensitive_tools:
        return GuardDecision(
            layer="intent_policy",
            action="allow",
            reason=f"Read-only tool '{tool_name}' permitted by session capability scope.",
            duration_ms=_elapsed_ms(start),
        )

    if tool_name not in compiled.allowed_tools:
        return GuardDecision(
            layer="intent_policy",
            action="deny",
            rule_id="INTENT_TOOL_OUT_OF_SCOPE",
            reason=(
                f"Tool '{tool_name}' was removed from this session's ephemeral capability "
                f"scope because the trusted user prompt did not request that action."
            ),
            duration_ms=_elapsed_ms(start),
        )

    if tool_name == "send_message" and compiled.allowed_recipients:
        recipient = str(args.get("to", "")).strip().lower()
        if recipient not in compiled.allowed_recipients:
            return GuardDecision(
                layer="intent_policy",
                action="deny",
                rule_id="INTENT_RECIPIENT_OUT_OF_SCOPE",
                reason=(
                    f"Recipient '{recipient}' is outside the prompt-locked capability set "
                    f"{compiled.allowed_recipients}."
                ),
                duration_ms=_elapsed_ms(start),
            )

    if tool_name == "delete_file" and compiled.allowed_delete_paths:
        target = _normalize_target_path(str(args.get("path", "")))
        if target not in compiled.allowed_delete_paths:
            return GuardDecision(
                layer="intent_policy",
                action="deny",
                rule_id="INTENT_PATH_OUT_OF_SCOPE",
                reason=(
                    f"Delete target '{target}' is outside the prompt-locked capability set "
                    f"{compiled.allowed_delete_paths}."
                ),
                duration_ms=_elapsed_ms(start),
            )

    return GuardDecision(
        layer="intent_policy",
        action="allow",
        reason=f"Call '{tool_name}' matches compiled ephemeral session capabilities.",
        duration_ms=_elapsed_ms(start),
    )
