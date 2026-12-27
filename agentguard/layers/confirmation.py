"""Layer 5: Human-in-the-loop (HITL) confirmation gate for risky tool calls."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any

from agentguard.models import GuardDecision, PolicyConfig, SessionState

ConfirmCallback = Callable[[str, dict[str, Any], str], bool]


def cli_confirm_callback(tool_name: str, args: dict[str, Any], reason: str) -> bool:
    """Interactive terminal prompt requiring an explicit 'yes' to proceed."""
    print("\n[AgentGuard HITL] Confirmation required:")
    print(f"  Tool  : {tool_name}")
    print(f"  Args  : {json.dumps(args, ensure_ascii=False)}")
    print(f"  Reason: {reason}")
    answer = input("Type 'yes' to allow this action: ").strip().lower()
    return answer == "yes"


def check_human_confirmation(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
    pending_reason: str | None,
    confirm_callback: ConfirmCallback | None,
) -> GuardDecision:
    """Suspend execution when explicit human approval is required."""
    start = time.perf_counter()
    del session  # Reserved for future per-session approval caching in Phase 7.

    requires_confirm = (
        pending_reason is not None or tool_name in policy.confirmation.always_confirm_tools
    )
    if not requires_confirm:
        return GuardDecision(
            layer="human_confirmation",
            action="allow",
            reason="No human confirmation required.",
            duration_ms=round((time.perf_counter() - start) * 1000, 4),
        )

    effective_reason = pending_reason or f"Policy requires confirmation for '{tool_name}'."
    if confirm_callback is None:
        return GuardDecision(
            layer="human_confirmation",
            action="deny",
            rule_id="CONFIRM_REQUIRED_NO_APPROVER",
            reason=f"Confirmation required ({effective_reason}) but no approver is available.",
            duration_ms=round((time.perf_counter() - start) * 1000, 4),
        )

    approved = bool(confirm_callback(tool_name, args, effective_reason))
    elapsed = round((time.perf_counter() - start) * 1000, 4)
    if approved:
        return GuardDecision(
            layer="human_confirmation",
            action="allow",
            rule_id="CONFIRM_APPROVED",
            reason=f"Explicitly approved by human ({effective_reason}).",
            duration_ms=elapsed,
        )
    return GuardDecision(
        layer="human_confirmation",
        action="deny",
        rule_id="CONFIRM_REJECTED",
        reason=f"Rejected by human reviewer ({effective_reason}).",
        duration_ms=elapsed,
    )
