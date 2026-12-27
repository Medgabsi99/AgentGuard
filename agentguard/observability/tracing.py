"""OpenTelemetry tracing for AgentGuard (local JSONL + optional OTLP/Langfuse export)."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from agentguard.models import AuditEntry
from agentguard.security import redact_text

DEFAULT_AUDIT_LOG_PATH = Path("reports/runs/audit.jsonl")
DEFAULT_OTEL_LOG_PATH = Path("reports/runs/otel_traces.jsonl")

try:
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
    from opentelemetry.sdk.trace.export import (
        BatchSpanProcessor,
        SimpleSpanProcessor,
        SpanExporter,
        SpanExportResult,
    )
    from opentelemetry.trace import Status, StatusCode

    OTEL_AVAILABLE = True
except ImportError:  # pragma: no cover - optional dependency fallback
    OTEL_AVAILABLE = False
    OTLPSpanExporter = Any  # type: ignore[assignment,misc]
    Resource = Any  # type: ignore[assignment,misc]
    ReadableSpan = Any  # type: ignore[assignment,misc]
    TracerProvider = Any  # type: ignore[assignment,misc]
    BatchSpanProcessor = Any  # type: ignore[assignment,misc]
    SimpleSpanProcessor = Any  # type: ignore[assignment,misc]
    SpanExporter = object  # type: ignore[assignment,misc]
    SpanExportResult = Any  # type: ignore[assignment,misc]
    Status = Any  # type: ignore[assignment,misc]
    StatusCode = Any  # type: ignore[assignment,misc]


def parse_otlp_headers(raw_headers: str | None) -> dict[str, str]:
    """Parse standard ``OTEL_EXPORTER_OTLP_HEADERS`` (``k1=v1,k2=v2``) into a dict."""
    if not raw_headers or not raw_headers.strip():
        return {}
    parsed: dict[str, str] = {}
    for pair in raw_headers.split(","):
        if "=" not in pair:
            continue
        key, value = pair.split("=", 1)
        clean_key = key.strip()
        clean_val = value.strip()
        if clean_key and clean_val:
            parsed[clean_key] = clean_val
    return parsed


def _normalize_otlp_traces_endpoint(endpoint: str) -> str:
    """Append ``/v1/traces`` when a base OTLP/HTTP endpoint (like Langfuse) is supplied."""
    cleaned = endpoint.strip().rstrip("/")
    if cleaned.endswith("/v1/traces"):
        return cleaned
    return f"{cleaned}/v1/traces"


def _span_to_dict(span: ReadableSpan, service_name: str) -> dict[str, Any]:
    ctx = span.get_span_context()
    parent_id = f"{span.parent.span_id:016x}" if span.parent is not None else None
    start_ns = int(span.start_time or 0)
    end_ns = int(span.end_time or start_ns)
    duration_ms = round(max(0, end_ns - start_ns) / 1_000_000, 4)
    raw_attrs = dict(span.attributes or {})
    safe_attrs: dict[str, Any] = {}
    for k, v in raw_attrs.items():
        if isinstance(v, str):
            safe_attrs[k] = redact_text(v)
        elif isinstance(v, (int, float, bool)) or v is None:
            safe_attrs[k] = v
        else:
            safe_attrs[k] = redact_text(str(v))
    return {
        "trace_id": f"{ctx.trace_id:032x}",
        "span_id": f"{ctx.span_id:016x}",
        "parent_span_id": parent_id,
        "name": span.name,
        "service_name": service_name,
        "start_time_unix_nano": start_ns,
        "end_time_unix_nano": end_ns,
        "duration_ms": duration_ms,
        "status": span.status.status_code.name,
        "status_description": redact_text(span.status.description or ""),
        "attributes": safe_attrs,
    }


class JSONLSpanExporter(SpanExporter):
    """Lightweight OpenTelemetry exporter writing one JSON span per line for local inspection."""

    def __init__(self, jsonl_path: Path, service_name: str = "agentguard") -> None:
        self.jsonl_path = jsonl_path
        self.service_name = service_name
        self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        """Append finished spans as JSONL lines."""
        try:
            with self.jsonl_path.open("a", encoding="utf-8") as handle:
                for span in spans:
                    record = _span_to_dict(span, self.service_name)
                    handle.write(json.dumps(record, ensure_ascii=False) + "\n")
            return SpanExportResult.SUCCESS
        except OSError:
            return SpanExportResult.FAILURE

    def shutdown(self) -> None:
        """No persistent file descriptor to close."""


class AgentGuardTracer:
    """Dedicated OpenTelemetry tracer emitting parent + per-layer AgentGuard spans.

    Supports zero-infrastructure local JSONL export and optional OTLP/HTTP export
    compatible with Jaeger, Grafana Tempo, and Langfuse Cloud (free tier).
    """

    def __init__(
        self,
        *,
        jsonl_path: Path | None = None,
        otlp_endpoint: str | None = None,
        otlp_headers: dict[str, str] | None = None,
        service_name: str | None = None,
        enabled: bool = True,
    ) -> None:
        self.service_name = service_name or os.getenv("OTEL_SERVICE_NAME", "agentguard")
        self.jsonl_path = jsonl_path
        resolved_endpoint = (
            otlp_endpoint
            if otlp_endpoint is not None
            else os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
        ).strip()
        self.otlp_endpoint = (
            _normalize_otlp_traces_endpoint(resolved_endpoint) if resolved_endpoint else ""
        )
        resolved_headers = (
            otlp_headers
            if otlp_headers is not None
            else parse_otlp_headers(os.getenv("OTEL_EXPORTER_OTLP_HEADERS"))
        )
        self.enabled = bool(
            enabled and OTEL_AVAILABLE and (self.jsonl_path is not None or self.otlp_endpoint)
        )
        self._provider: TracerProvider | None = None
        self._tracer: Any = None

        if self.enabled:
            resource = Resource.create({"service.name": self.service_name})
            provider = TracerProvider(resource=resource)
            if self.jsonl_path is not None:
                provider.add_span_processor(
                    SimpleSpanProcessor(
                        JSONLSpanExporter(self.jsonl_path, service_name=self.service_name)
                    )
                )
            if self.otlp_endpoint:
                provider.add_span_processor(
                    BatchSpanProcessor(
                        OTLPSpanExporter(
                            endpoint=self.otlp_endpoint,
                            headers=resolved_headers or None,
                        )
                    )
                )
            self._provider = provider
            self._tracer = provider.get_tracer("agentguard.firewall", "0.2.0")

    def emit_audit_trace(self, audit: AuditEntry) -> tuple[str | None, str | None]:
        """Emit one parent span and child per-layer spans for an ``AuditEntry``."""
        if not self.enabled or self._tracer is None:
            return (None, None)

        total_ns = max(1_000, round(audit.total_duration_ms * 1_000_000))
        end_ns = time.time_ns()
        start_ns = end_ns - total_ns

        parent_attrs: dict[str, Any] = {
            "agentguard.tool_name": audit.tool_name,
            "agentguard.final_action": audit.final_action,
            "agentguard.deciding_layer": audit.deciding_layer,
            "agentguard.rule_id": audit.rule_id or "none",
            "agentguard.reason": redact_text(audit.reason[:300]),
            "agentguard.total_duration_ms": audit.total_duration_ms,
            "agentguard.total_cost_usd": audit.total_cost_usd,
            "agentguard.layers_evaluated": len(audit.layer_decisions),
            # Langfuse observation compatibility attribute
            "langfuse.observation.type": "guardrail",
        }
        parent_span = self._tracer.start_span(
            name="agentguard.evaluate",
            start_time=start_ns,
            attributes=parent_attrs,
        )
        ctx = parent_span.get_span_context()
        trace_id_hex = f"{ctx.trace_id:032x}"
        span_id_hex = f"{ctx.span_id:016x}"

        # Build sequential child spans inside the parent window matching measured layer timings.
        cursor_ns = start_ns
        has_judge_error = False
        from opentelemetry.trace import set_span_in_context

        parent_ctx = set_span_in_context(parent_span)
        for dec in audit.layer_decisions:
            child_dur_ns = max(1_000, round(dec.duration_ms * 1_000_000))
            child_end_ns = cursor_ns + child_dur_ns
            if dec.rule_id and (
                dec.rule_id.startswith("JUDGE_ERROR")
                or dec.rule_id.startswith("JUDGE_UNAVAILABLE")
                or dec.rule_id.startswith("JUDGE_COST_CAP")
            ):
                has_judge_error = True
            child_attrs: dict[str, Any] = {
                "agentguard.layer": dec.layer,
                "agentguard.action": dec.action,
                "agentguard.rule_id": dec.rule_id or "none",
                "agentguard.reason": redact_text(dec.reason[:300]),
                "agentguard.duration_ms": dec.duration_ms,
                "agentguard.cost_usd": dec.cost_usd,
                "gen_ai.usage.input_tokens": dec.prompt_tokens,
                "gen_ai.usage.output_tokens": dec.output_tokens,
                "agentguard.thinking_tokens": dec.thinking_tokens,
            }
            child_span = self._tracer.start_span(
                name=f"agentguard.layer.{dec.layer}",
                context=parent_ctx,
                start_time=cursor_ns,
                attributes=child_attrs,
            )
            if dec.rule_id and (
                dec.rule_id.startswith("JUDGE_ERROR")
                or dec.rule_id.startswith("JUDGE_UNAVAILABLE")
                or dec.rule_id.startswith("JUDGE_COST_CAP")
            ):
                child_span.set_status(Status(StatusCode.ERROR, redact_text(dec.reason[:200])))
            else:
                child_span.set_status(Status(StatusCode.OK))
            child_span.end(end_time=child_end_ns)
            cursor_ns = child_end_ns

        if has_judge_error:
            parent_span.set_status(Status(StatusCode.ERROR, audit.reason[:200]))
        else:
            parent_span.set_status(Status(StatusCode.OK))
        parent_span.end(end_time=max(end_ns, cursor_ns))
        return (trace_id_hex, span_id_hex)

    def force_flush(self) -> None:
        """Flush buffered OTLP spans."""
        if self._provider is not None:
            self._provider.force_flush()

    def shutdown(self) -> None:
        """Flush and close span processors."""
        if self._provider is not None:
            self._provider.shutdown()
