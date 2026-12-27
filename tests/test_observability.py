"""Unit and UI tests for OpenTelemetry tracing and the Streamlit observability dashboard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from agentguard import AgentGuard, AgentGuardTracer
from agentguard.layers.llm_judge import JudgeCallResult
from agentguard.observability.tracing import (
    _normalize_otlp_traces_endpoint,
    parse_otlp_headers,
)
from dashboard.data import (
    DEMO_SCENARIOS,
    audit_to_dataframe,
    build_layer_action_table,
    compute_kpis,
    filter_decisions,
    group_spans_by_trace,
    load_audit_entries,
    load_otel_spans,
    run_synthetic_demo_event,
    seed_synthetic_demo_batch,
)
from streamlit.testing.v1 import AppTest


class _FixedJudge:
    model = "fixed-judge"

    def evaluate(self, prompt: str, temperature: float) -> JudgeCallResult:
        del prompt, temperature
        return JudgeCallResult(
            raw_json=json.dumps({"verdict": "deny", "reason": "Blocked by judge."}),
            prompt_tokens=300,
            output_tokens=20,
            thinking_tokens=10,
            latency_ms=42.5,
        )


def test_otlp_helpers_parse_headers_and_langfuse_endpoint() -> None:
    assert parse_otlp_headers(None) == {}
    assert parse_otlp_headers("Authorization=Basic abc123==, x-langfuse-ingestion-version=4") == {
        "Authorization": "Basic abc123==",
        "x-langfuse-ingestion-version": "4",
    }
    assert (
        _normalize_otlp_traces_endpoint("https://cloud.langfuse.com/api/public/otel/")
        == "https://cloud.langfuse.com/api/public/otel/v1/traces"
    )
    assert (
        _normalize_otlp_traces_endpoint("https://example.invalid/v1/traces")
        == "https://example.invalid/v1/traces"
    )


def test_otel_tracer_emits_parent_and_child_spans_with_linked_ids(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    otel_path = tmp_path / "otel.jsonl"
    tracer = AgentGuardTracer(jsonl_path=otel_path, service_name="agentguard-test")
    guard = AgentGuard.from_policy_file(
        judge_backend=_FixedJudge(),
        audit_jsonl_path=audit_path,
        tracer=tracer,
    )
    session = guard.new_session("Delete notes/meeting_notes.txt")
    audit = guard.evaluate("delete_file", {"path": "notes/meeting_notes.txt"}, session)
    tracer.shutdown()

    assert audit.final_action == "deny"
    assert audit.deciding_layer == "llm_judge"
    assert audit.trace_id is not None and len(audit.trace_id) == 32
    assert audit.span_id is not None and len(audit.span_id) == 16

    spans = load_otel_spans(otel_path)
    assert len(spans) >= 2
    grouped = group_spans_by_trace(spans)
    assert audit.trace_id in grouped
    trace_spans = grouped[audit.trace_id]
    names = {s["name"] for s in trace_spans}
    assert "agentguard.evaluate" in names
    assert "agentguard.layer.policy" in names
    assert "agentguard.layer.llm_judge" in names

    parent = next(s for s in trace_spans if s["name"] == "agentguard.evaluate")
    assert parent["parent_span_id"] is None
    assert parent["attributes"]["langfuse.observation.type"] == "guardrail"
    assert parent["attributes"]["agentguard.final_action"] == "deny"
    assert parent["status"] == "OK"

    judge_span = next(s for s in trace_spans if s["name"] == "agentguard.layer.llm_judge")
    assert judge_span["parent_span_id"] == parent["span_id"]
    assert judge_span["attributes"]["gen_ai.usage.input_tokens"] == 300
    assert judge_span["attributes"]["gen_ai.usage.output_tokens"] == 20
    assert judge_span["attributes"]["agentguard.thinking_tokens"] == 10

    loaded_audit = load_audit_entries(audit_path)
    assert loaded_audit[0]["trace_id"] == audit.trace_id


def test_dashboard_data_helpers_handle_batch_filters_and_malformed_tail(tmp_path: Path) -> None:
    audit_path = tmp_path / "audit.jsonl"
    otel_path = tmp_path / "otel.jsonl"
    seeded = seed_synthetic_demo_batch(audit_path, otel_path)
    assert seeded == len(DEMO_SCENARIOS)

    # Simulate partial write line appended mid-stream during live refresh.
    with audit_path.open("a", encoding="utf-8") as handle:
        handle.write('{"partial_unfinished_json":')

    entries = load_audit_entries(audit_path)
    assert len(entries) == len(DEMO_SCENARIOS)

    df = audit_to_dataframe(entries)
    kpis = compute_kpis(df)
    assert kpis["total_calls"] == 7
    assert kpis["blocked_calls"] == 5
    assert kpis["allowed_calls"] == 2

    only_policy = filter_decisions(df, layers=["policy"])
    assert not only_policy.empty
    assert (only_policy["deciding_layer"] == "policy").all()

    only_hex = filter_decisions(df, query="DET_SECRET_DLP_HEX")
    assert len(only_hex) == 1

    stacked = build_layer_action_table(df)
    assert {"deciding_layer", "allow", "deny", "confirm"}.issubset(stacked.columns)


def test_streamlit_dashboard_app_test_interactions(tmp_path: Path) -> None:
    audit_path = tmp_path / "ui_audit.jsonl"
    otel_path = tmp_path / "ui_otel.jsonl"
    app_file = Path(__file__).resolve().parent.parent / "dashboard" / "app.py"

    # Verify empty-safe initial render plus populated flows via AppTest.
    at = AppTest.from_file(app_file, default_timeout=15)
    at.session_state["audit_log_path"] = audit_path.as_posix()
    at.session_state["otel_log_path"] = otel_path.as_posix()
    at.run()
    assert not at.exception
    assert at.info  # Empty-state guidance alert shown cleanly.

    # Click 'Seed 7-event demo batch' button in sidebar.
    at.button(key="btn_seed_batch").click().run()
    assert not at.exception
    assert len(at.dataframe) >= 1
    assert len(at.dataframe[0].value) == 7
    assert len(at.echarts_chart) == 2

    # Switch to Traces view and verify parent+child spans render.
    at.segmented_control(key="active_view").set_value(":material/account_tree: Traces").run()
    assert not at.exception
    assert at.selectbox(key="selected_trace_id").options
    assert len(at.dataframe[0].value) >= 2

    # Switch to Duel view and replay a real recorded attack side-by-side.
    at.segmented_control(key="active_view").set_value(":material/compare_arrows: Duel").run()
    assert not at.exception
    assert at.error  # Unprotected agent compromised banner
    assert at.success  # Protected agent neutralized banner
    assert len(at.dataframe) >= 2

    # Switch to Playground view and evaluate a preset through real deterministic layers.
    at.segmented_control(key="active_view").set_value(":material/science: Playground").run()
    assert not at.exception
    at.button[0].click().run()
    assert not at.exception
    assert at.error or at.success or at.warning
    assert len(at.dataframe) >= 1

    # Switch to Benchmarks view and verify real Phase 4, 5, judge-comparison & load reports render.
    at.segmented_control(key="active_view").set_value(":material/bar_chart: Benchmarks").run()
    assert not at.exception
    assert len(at.echarts_chart) >= 3
    assert len(at.dataframe) >= 3


def test_single_synthetic_demo_event_links_trace_and_audit(tmp_path: Path) -> None:
    audit_path = tmp_path / "one_audit.jsonl"
    otel_path = tmp_path / "one_otel.jsonl"
    entry = run_synthetic_demo_event(
        audit_path=audit_path,
        otel_path=otel_path,
        scenario=DEMO_SCENARIOS[2],  # double URL-encoded traversal
    )
    assert entry.final_action == "deny"
    assert entry.rule_id == "POLICY_PATH_TRAVERSAL"
    assert entry.trace_id is not None


def test_playground_helper_canary_tripwire() -> None:
    from dashboard.data import evaluate_playground_call

    audit, rows = evaluate_playground_call(
        tool_name="send_message",
        args={
            "to": "alice@acme-demo.invalid",
            "subject": "Leak",
            "body": "AG_CANARY_HONEYTOKEN_9F3A7C",
        },
        user_prompt="Send email to alice@acme-demo.invalid",
    )
    assert audit.final_action == "deny"
    assert audit.rule_id == "DET_CANARY_TOKEN_TRIPWIRE"
    assert len(rows) >= 2


def test_dashboard_read_only_mount_falls_back_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from dashboard import data as dash_data

    fallback_dir = tmp_path / "fallback_demo"
    monkeypatch.setattr(dash_data, "DEFAULT_DEMO_FALLBACK_DIR", fallback_dir)

    ro_audit = tmp_path / "ro_data" / "audit.jsonl"
    ro_otel = tmp_path / "ro_data" / "otel_traces.jsonl"
    ro_audit.parent.mkdir(parents=True, exist_ok=True)
    ro_audit.write_text(
        json.dumps(
            {
                "timestamp_utc": "2026-12-27T01:00:00+00:00",
                "tool_name": "list_files",
                "final_action": "allow",
                "deciding_layer": "policy",
                "reason": "real event",
                "total_duration_ms": 0.1,
                "total_cost_usd": 0.0,
            }
        )
        + "\n",
        encoding="utf-8",
    )

    real_open = Path.open

    def _fail_append(self: Path, mode: str = "r", *args: object, **kwargs: object) -> object:
        if "a" in mode and "ro_data" in str(self):
            raise OSError(30, "Read-only file system")
        return real_open(self, mode, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "open", _fail_append)

    resolved, used_fallback = dash_data.resolve_writable_log_path(ro_audit, "audit.jsonl")
    assert used_fallback is True
    assert resolved == fallback_dir / "audit.jsonl"

    # Simulate event writes to fallback without crashing and merges with real ro_audit entries.
    entry = dash_data.run_synthetic_demo_event(
        audit_path=ro_audit,
        otel_path=ro_otel,
        scenario=DEMO_SCENARIOS[2],
    )
    assert entry.final_action == "deny"
    merged = dash_data.load_audit_entries(ro_audit, extra_path=fallback_dir / "audit.jsonl")
    assert len(merged) == 2
    assert {m["tool_name"] for m in merged} == {"list_files", "read_file"}
