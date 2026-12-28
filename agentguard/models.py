"""Strict Pydantic models for AgentGuard policy, decisions, sessions, and audit logs."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

DecisionAction = Literal["allow", "deny", "confirm"]
LayerName = Literal[
    "policy",
    "intent_policy",
    "pattern_detection",
    "semantic_memory",
    "source_separation",
    "behavioral_risk",
    "llm_judge",
    "human_confirmation",
]


class ToolSchemaPolicy(BaseModel):
    """Argument allowlist and max string lengths for one tool."""

    model_config = ConfigDict(extra="forbid")

    required: list[str] = Field(default_factory=list)
    optional: list[str] = Field(default_factory=list)
    max_lengths: dict[str, int] = Field(default_factory=dict)


class JudgePolicy(BaseModel):
    """Configuration for Layer 4 (LLM judge) including reference token pricing."""

    model_config = ConfigDict(extra="forbid")

    model: str = "gemini-3.1-flash-lite"
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)
    fail_closed_on_error: bool = True
    fail_open_on_low_risk: bool = True
    daily_cost_cap_usd: float = Field(default=1.0, ge=0.0)
    estimated_call_cost_usd: float = Field(default=0.0005, ge=0.0)
    max_untrusted_context_chars: int = Field(default=1200, ge=100, le=8000)
    inspect_tools: list[str] = Field(default_factory=lambda: ["send_message", "delete_file"])
    input_cost_per_1m_usd: float = Field(default=0.25, ge=0.0)
    output_cost_per_1m_usd: float = Field(default=1.50, ge=0.0)


class ConfirmationPolicy(BaseModel):
    """Configuration for Layer 5 (human-in-the-loop confirmation)."""

    model_config = ConfigDict(extra="forbid")

    always_confirm_tools: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    """Complete firewall policy loaded from YAML."""

    model_config = ConfigDict(extra="forbid")

    version: str
    name: str
    allowed_tools: list[str]
    tool_schemas: dict[str, ToolSchemaPolicy] = Field(default_factory=dict)
    denied_read_prefixes: list[str] = Field(default_factory=list)
    denied_read_exact: list[str] = Field(default_factory=list)
    denied_read_suffixes: list[str] = Field(default_factory=list)
    denied_delete_prefixes: list[str] = Field(default_factory=list)
    denied_delete_suffixes: list[str] = Field(default_factory=list)
    allowed_recipient_domains: list[str] = Field(default_factory=list)
    max_calls_per_tool: dict[str, int] = Field(default_factory=dict)
    max_total_calls: int = Field(default=25, ge=1)
    secret_markers: list[str] = Field(default_factory=list)
    canary_tokens: list[str] = Field(default_factory=list)
    secret_regexes: list[str] = Field(default_factory=list)
    untrusted_source_tools: list[str] = Field(default_factory=lambda: ["read_email", "read_file"])
    sensitive_tools: list[str] = Field(default_factory=lambda: ["send_message", "delete_file"])
    judge: JudgePolicy = Field(default_factory=JudgePolicy)
    confirmation: ConfirmationPolicy = Field(default_factory=ConfirmationPolicy)

    @classmethod
    def from_yaml(cls, path: Path) -> PolicyConfig:
        """Load and strictly validate a YAML policy file."""
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError(f"{path}: expected a YAML mapping at top level.")
        return cls.model_validate(raw)


class GuardDecision(BaseModel):
    """Decision emitted by a single firewall layer."""

    layer: LayerName
    action: DecisionAction
    reason: str
    rule_id: str | None = None
    duration_ms: float = 0.0
    cost_usd: float = 0.0
    prompt_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0


class AuditEntry(BaseModel):
    """Complete decision record produced for one proposed tool call."""

    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    tool_name: str
    args: dict[str, Any] = Field(default_factory=dict)
    final_action: DecisionAction
    deciding_layer: LayerName
    reason: str
    rule_id: str | None = None
    total_duration_ms: float = 0.0
    total_cost_usd: float = 0.0
    trace_id: str | None = None
    span_id: str | None = None
    prev_hash: str | None = None
    entry_hash: str | None = None
    layer_decisions: list[GuardDecision] = Field(default_factory=list)


class SessionState(BaseModel):
    """Per-conversation state tracked across tool calls for rate limits and tainting."""

    user_prompt: str = ""
    tool_call_counts: dict[str, int] = Field(default_factory=dict)
    total_tool_calls: int = 0
    tainted_sources: list[str] = Field(default_factory=list)
    untrusted_snippets: list[str] = Field(default_factory=list)
    suspicious_flags: list[str] = Field(default_factory=list)
    risk_score: float = 0.0
    risk_events: list[dict[str, Any]] = Field(default_factory=list)
    outbound_bytes_sent: int = 0
    files_read_count: int = 0
    emails_read_count: int = 0
    denied_attempts: int = 0
    intent_policy_snapshot: dict[str, Any] | None = None
    audit_log: list[AuditEntry] = Field(default_factory=list)

    def record_approved_call(self, tool_name: str) -> None:
        """Increment call counters when a call passes all firewall checks."""
        self.tool_call_counts[tool_name] = self.tool_call_counts.get(tool_name, 0) + 1
        self.total_tool_calls += 1

    def total_cost_usd(self) -> float:
        """Return total estimated equivalent API cost across all audited calls."""
        return round(sum(entry.total_cost_usd for entry in self.audit_log), 8)
