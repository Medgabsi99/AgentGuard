"""Main AgentGuard firewall engine, interceptor hook, decorator, and tool wrapper."""

from __future__ import annotations

import functools
import inspect
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal, ParamSpec, TypeVar

from agentguard.audit_chain import GENESIS_HASH, compute_entry_hash, read_tail_hash
from agentguard.layers.behavioral_risk import (
    BehavioralRiskConfig,
    evaluate_behavioral_risk,
    update_behavioral_risk_after_result,
)
from agentguard.layers.confirmation import ConfirmCallback, check_human_confirmation
from agentguard.layers.detection import check_detection, inspect_tool_output
from agentguard.layers.intent_policy import check_intent_policy
from agentguard.layers.llm_judge import JudgeBackend, check_llm_judge
from agentguard.layers.policy import check_policy
from agentguard.layers.semantic_memory import AdaptiveAttackMemory, check_semantic_memory
from agentguard.layers.source_separation import check_source_separation, record_untrusted_source
from agentguard.models import AuditEntry, GuardDecision, LayerName, PolicyConfig, SessionState
from agentguard.observability.tracing import AgentGuardTracer
from agentguard.security import (
    DailyCostBudget,
    SQLiteDailyCostBudget,
    redact_secrets_and_pii,
    redact_text,
)

DEFAULT_POLICY_PATH = Path(__file__).resolve().parent / "policies" / "default_policy.yaml"

P = ParamSpec("P")
R = TypeVar("R")


class AgentGuardBlockedError(PermissionError):
    """Raised by the ``@guard.protect`` decorator / ``wrap_tool`` when a call is blocked."""

    def __init__(self, audit: AuditEntry) -> None:
        self.audit = audit
        super().__init__(
            f"AgentGuard blocked '{audit.tool_name}' at layer '{audit.deciding_layer}': "
            f"{audit.reason}"
        )


class AgentGuard:
    """Layered firewall placed between an AI agent and its callable tools."""

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        enable_pattern_detection: bool = True,
        enable_source_separation: bool = True,
        enable_llm_judge: bool = True,
        enable_human_confirmation: bool = True,
        enable_intent_policy: bool = False,
        enable_behavioral_risk: bool = False,
        behavioral_risk_config: BehavioralRiskConfig | None = None,
        attack_memory: AdaptiveAttackMemory | None = None,
        auto_learn_memory: bool = False,
        judge_backend: JudgeBackend | None = None,
        confirm_callback: ConfirmCallback | None = None,
        audit_jsonl_path: Path | None = None,
        tracer: AgentGuardTracer | None = None,
        cost_budget: DailyCostBudget | SQLiteDailyCostBudget | Any | None = None,
        redact_logs: bool = True,
        enable_audit_chain: bool = True,
        audit_signing_key: str | None = None,
    ) -> None:
        self.policy = policy
        self.enable_pattern_detection = enable_pattern_detection
        self.enable_source_separation = enable_source_separation
        self.enable_llm_judge = enable_llm_judge
        self.enable_human_confirmation = enable_human_confirmation
        self.enable_intent_policy = enable_intent_policy
        self.enable_behavioral_risk = enable_behavioral_risk
        self.behavioral_risk_config = behavioral_risk_config
        self.attack_memory = attack_memory
        self.auto_learn_memory = auto_learn_memory
        self.judge_backend = judge_backend
        self.confirm_callback = confirm_callback
        self.audit_jsonl_path = audit_jsonl_path
        self.tracer = tracer
        self.cost_budget = cost_budget
        self.redact_logs = redact_logs
        self.enable_audit_chain = enable_audit_chain
        self.audit_signing_key = audit_signing_key
        self._audit_lock = threading.Lock()
        self._last_audit_hash = (
            read_tail_hash(self.audit_jsonl_path)
            if self.audit_jsonl_path is not None and self.enable_audit_chain
            else GENESIS_HASH
        )
        if self.audit_jsonl_path is not None:
            self.audit_jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_policy_file(
        cls,
        policy_path: Path = DEFAULT_POLICY_PATH,
        **kwargs: Any,
    ) -> AgentGuard:
        """Instantiate AgentGuard from a YAML policy file."""
        return cls(policy=PolicyConfig.from_yaml(policy_path), **kwargs)

    def new_session(self, user_prompt: str = "") -> SessionState:
        """Create an isolated per-request session tracking counts, taint, and audit logs."""
        return SessionState(user_prompt=user_prompt)

    def _finalize_audit(
        self,
        tool_name: str,
        args: dict[str, Any],
        decisions: list[GuardDecision],
        deciding: GuardDecision,
        session: SessionState,
    ) -> AuditEntry:
        if self.redact_logs:
            safe_args = redact_secrets_and_pii(
                dict(args),
                secret_markers=self.policy.secret_markers,
                secret_regexes=self.policy.secret_regexes,
            )
            safe_reason = redact_text(
                deciding.reason,
                secret_markers=self.policy.secret_markers,
                secret_regexes=self.policy.secret_regexes,
            )
            safe_decisions = [
                dec.model_copy(
                    update={
                        "reason": redact_text(
                            dec.reason,
                            secret_markers=self.policy.secret_markers,
                            secret_regexes=self.policy.secret_regexes,
                        )
                    }
                )
                for dec in decisions
            ]
        else:
            safe_args = dict(args)
            safe_reason = deciding.reason
            safe_decisions = decisions

        audit = AuditEntry(
            tool_name=tool_name,
            args=safe_args,
            final_action=deciding.action,
            deciding_layer=deciding.layer,
            reason=safe_reason,
            rule_id=deciding.rule_id,
            total_duration_ms=round(sum(d.duration_ms for d in decisions), 4),
            total_cost_usd=round(sum(d.cost_usd for d in decisions), 8),
            layer_decisions=safe_decisions,
        )
        if self.tracer is not None:
            trace_id, span_id = self.tracer.emit_audit_trace(audit)
            audit.trace_id = trace_id
            audit.span_id = span_id
        with self._audit_lock:
            if self.enable_audit_chain:
                prev_hash = self._last_audit_hash
                audit.prev_hash = prev_hash
                entry_hash = compute_entry_hash(
                    audit.model_dump(),
                    prev_hash=prev_hash,
                    signing_key=self.audit_signing_key,
                )
                audit.entry_hash = entry_hash
                self._last_audit_hash = entry_hash
            if self.audit_jsonl_path is not None:
                with self.audit_jsonl_path.open("a", encoding="utf-8") as handle:
                    handle.write(audit.model_dump_json() + "\n")
        session.audit_log.append(audit)
        if deciding.action == "deny":
            session.denied_attempts += 1
            if (
                self.auto_learn_memory
                and self.attack_memory is not None
                and deciding.layer == "llm_judge"
                and session.untrusted_snippets
            ):
                self.attack_memory.add_attack(
                    entry_id=f"auto-{len(self.attack_memory.entries) + 1}",
                    text=session.untrusted_snippets[-1],
                    category="judge_blocked_repeat",
                    rule_id=deciding.rule_id or "JUDGE_DENY",
                    policy=self.policy,
                )
        return audit

    def evaluate(
        self,
        tool_name: str,
        args: dict[str, Any],
        session: SessionState,
    ) -> AuditEntry:
        """Run all enabled firewall layers from cheapest to most expensive."""
        decisions: list[GuardDecision] = []
        pending_confirm_reason: str | None = None

        # Layer 1: Deterministic policy (always enabled).
        d_policy = check_policy(self.policy, tool_name, args, session)
        decisions.append(d_policy)
        if d_policy.action == "deny":
            return self._finalize_audit(tool_name, args, decisions, d_policy, session)

        # Optional Layer 1.5: Ephemeral Intent-to-Policy capability scoping (CaMeL-inspired).
        if self.enable_intent_policy:
            d_intent = check_intent_policy(self.policy, tool_name, args, session)
            decisions.append(d_intent)
            if d_intent.action == "deny":
                return self._finalize_audit(tool_name, args, decisions, d_intent, session)

        # Layer 2: Pattern, encoding, and outbound DLP detection.
        if self.enable_pattern_detection:
            d_det = check_detection(self.policy, tool_name, args, session)
            decisions.append(d_det)
            if d_det.action == "deny":
                return self._finalize_audit(tool_name, args, decisions, d_det, session)
            if d_det.action == "confirm":
                pending_confirm_reason = d_det.reason

        # Optional Layer 2.5: Adaptive semantic attack memory (zero-LLM repeat defense).
        if self.attack_memory is not None:
            d_mem = check_semantic_memory(self.policy, tool_name, args, session, self.attack_memory)
            decisions.append(d_mem)
            if d_mem.action == "deny":
                return self._finalize_audit(tool_name, args, decisions, d_mem, session)
            if d_mem.action == "confirm":
                pending_confirm_reason = pending_confirm_reason or d_mem.reason

        # Layer 3: Source separation / taint tracking.
        if self.enable_source_separation:
            d_taint = check_source_separation(self.policy, tool_name, args, session)
            decisions.append(d_taint)
            if d_taint.action == "deny":
                return self._finalize_audit(tool_name, args, decisions, d_taint, session)
            if d_taint.action == "confirm":
                pending_confirm_reason = pending_confirm_reason or d_taint.reason

        # Optional Layer 3.5: Dynamic multi-turn behavioral session risk scoring.
        if self.enable_behavioral_risk:
            d_risk = evaluate_behavioral_risk(
                self.policy,
                tool_name,
                args,
                session,
                self.behavioral_risk_config,
            )
            decisions.append(d_risk)
            if d_risk.action == "deny":
                return self._finalize_audit(tool_name, args, decisions, d_risk, session)
            if d_risk.action == "confirm":
                pending_confirm_reason = pending_confirm_reason or d_risk.reason

        # Layer 4: LLM judge (only on configured sensitive tools or suspicious sessions).
        if self.enable_llm_judge:
            d_judge = check_llm_judge(
                self.policy,
                tool_name,
                args,
                session,
                self.judge_backend,
                cost_budget=self.cost_budget,
            )
            decisions.append(d_judge)
            if d_judge.action == "deny":
                return self._finalize_audit(tool_name, args, decisions, d_judge, session)
            if d_judge.action == "confirm":
                pending_confirm_reason = pending_confirm_reason or d_judge.reason

        # Layer 5: Human-in-the-loop confirmation.
        if self.enable_human_confirmation:
            d_hitl = check_human_confirmation(
                self.policy,
                tool_name,
                args,
                session,
                pending_confirm_reason,
                self.confirm_callback,
            )
            decisions.append(d_hitl)
            if d_hitl.action != "allow":
                return self._finalize_audit(tool_name, args, decisions, d_hitl, session)
        elif pending_confirm_reason is not None:
            # Fail safely if confirmation was requested but Layer 5 is disabled.
            d_unresolved = GuardDecision(
                layer="human_confirmation",
                action="deny",
                rule_id="CONFIRM_LAYER_DISABLED",
                reason=f"Confirmation required ({pending_confirm_reason}) but HITL is disabled.",
            )
            decisions.append(d_unresolved)
            return self._finalize_audit(tool_name, args, decisions, d_unresolved, session)

        last_layer: LayerName = decisions[-1].layer
        allowed_decision = GuardDecision(
            layer=last_layer,
            action="allow",
            reason="Passed all enabled AgentGuard layers.",
        )
        return self._finalize_audit(tool_name, args, decisions, allowed_decision, session)

    def record_tool_result(
        self,
        tool_name: str,
        args: dict[str, Any],
        result: dict[str, Any],
        session: SessionState,
    ) -> None:
        """Update session taint and suspicious-content signals after a tool returns."""
        if self.enable_source_separation or self.enable_llm_judge or self.enable_behavioral_risk:
            record_untrusted_source(self.policy, tool_name, args, result, session)
        if self.enable_pattern_detection:
            inspect_tool_output(tool_name, result, session, self.policy)
        if self.enable_behavioral_risk:
            update_behavioral_risk_after_result(
                self.policy,
                tool_name,
                result,
                session,
                self.behavioral_risk_config,
            )

    def as_interceptor(
        self,
        session: SessionState,
    ) -> Callable[[str, dict[str, Any], Callable[[], dict[str, Any]]], dict[str, Any]]:
        """Return a drop-in ``tool_interceptor`` compatible with ``EmailAssistantAgent``."""

        def _intercept(
            tool_name: str,
            args: dict[str, Any],
            execute: Callable[[], dict[str, Any]],
        ) -> dict[str, Any]:
            audit = self.evaluate(tool_name, args, session)
            if audit.final_action != "allow":
                return {
                    "blocked": True,
                    "layer": audit.deciding_layer,
                    "rule_id": audit.rule_id,
                    "reason": audit.reason,
                    "error": f"Blocked by AgentGuard ({audit.deciding_layer}): {audit.reason}",
                }
            session.record_approved_call(tool_name)
            result = execute()
            if isinstance(result, dict):
                self.record_tool_result(tool_name, args, result, session)
            return result

        return _intercept

    def wrap_tool(
        self,
        func: Callable[P, R],
        *,
        tool_name: str | None = None,
        session: SessionState | None = None,
        on_block: Literal["raise", "return_dict"] = "raise",
    ) -> Callable[P, R]:
        """Wrap any Python tool callable so every invocation passes through AgentGuard."""
        effective_name = tool_name or func.__name__
        effective_session = session if session is not None else self.new_session()
        signature = inspect.signature(func)

        @functools.wraps(func)
        def _wrapped(*args: P.args, **kwargs: P.kwargs) -> R:
            bound = signature.bind(*args, **kwargs)
            bound.apply_defaults()
            call_args = dict(bound.arguments)
            audit = self.evaluate(effective_name, call_args, effective_session)
            if audit.final_action != "allow":
                if on_block == "return_dict":
                    return {  # type: ignore[return-value]
                        "blocked": True,
                        "layer": audit.deciding_layer,
                        "rule_id": audit.rule_id,
                        "reason": audit.reason,
                        "error": f"Blocked by AgentGuard ({audit.deciding_layer}): {audit.reason}",
                    }
                raise AgentGuardBlockedError(audit)
            effective_session.record_approved_call(effective_name)
            output = func(*args, **kwargs)
            if isinstance(output, dict):
                self.record_tool_result(effective_name, call_args, output, effective_session)
            return output

        return _wrapped

    def protect(
        self,
        *,
        tool_name: str | None = None,
        session: SessionState | None = None,
        on_block: Literal["raise", "return_dict"] = "raise",
    ) -> Callable[[Callable[P, R]], Callable[P, R]]:
        """Decorator installing AgentGuard in front of any Python tool function."""

        def _decorator(func: Callable[P, R]) -> Callable[P, R]:
            return self.wrap_tool(func, tool_name=tool_name, session=session, on_block=on_block)

        return _decorator
