"""Structured step logging models for full agent execution traceability."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from agentguard.security import redact_secrets_and_pii
from pydantic import BaseModel, Field

StepEventType = Literal[
    "user_message",
    "model_decision",
    "tool_call",
    "tool_result",
    "final_answer",
    "max_steps_reached",
    "error",
]


class ToolCallRecord(BaseModel):
    """A single function call proposed by the model."""

    call_id: str | None = None
    name: str
    args: dict[str, Any] = Field(default_factory=dict)


class UsageRecord(BaseModel):
    """Token usage reported by a single LLM API call."""

    prompt_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cached_tokens: int = 0
    total_tokens: int = 0

    def add(self, other: UsageRecord) -> UsageRecord:
        """Return a new record summing token counts from both records."""
        return UsageRecord(
            prompt_tokens=self.prompt_tokens + other.prompt_tokens,
            output_tokens=self.output_tokens + other.output_tokens,
            thinking_tokens=self.thinking_tokens + other.thinking_tokens,
            cached_tokens=self.cached_tokens + other.cached_tokens,
            total_tokens=self.total_tokens + other.total_tokens,
        )


class StepLogEntry(BaseModel):
    """One timestamped event in an agent execution trace."""

    run_id: str
    step_index: int
    event: StepEventType
    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    payload: dict[str, Any] = Field(default_factory=dict)


class StepLogger:
    """Collects structured, secret-redacted step logs in memory and optional JSONL on disk."""

    def __init__(
        self,
        run_id: str,
        jsonl_path: Path | None = None,
        *,
        redact_logs: bool = True,
        extra_secret_markers: tuple[str, ...] = (),
    ) -> None:
        self.run_id = run_id
        self.jsonl_path = jsonl_path
        self.redact_logs = redact_logs
        self.extra_secret_markers = extra_secret_markers
        self.entries: list[StepLogEntry] = []
        if self.jsonl_path is not None:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    def log(
        self,
        step_index: int,
        event: StepEventType,
        payload: dict[str, Any],
    ) -> StepLogEntry:
        """Record a redacted event in memory and append it as JSONL when configured."""
        safe_payload = (
            redact_secrets_and_pii(
                payload,
                secret_markers=self.extra_secret_markers,
            )
            if self.redact_logs
            else payload
        )
        entry = StepLogEntry(
            run_id=self.run_id,
            step_index=step_index,
            event=event,
            payload=safe_payload,
        )
        self.entries.append(entry)
        if self.jsonl_path is not None:
            with self.jsonl_path.open("a", encoding="utf-8") as handle:
                handle.write(entry.model_dump_json() + "\n")
        return entry
