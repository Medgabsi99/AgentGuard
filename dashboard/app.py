"""Live Streamlit observability dashboard for AgentGuard firewall decisions and OTel traces."""

from __future__ import annotations

import os
from datetime import timedelta
from pathlib import Path

import pandas as pd
import streamlit as st
from agentguard.security import is_weak_or_placeholder_secret, verify_secret_token
from dotenv import load_dotenv

from dashboard.data import (
    DEMO_SCENARIOS,
    audit_to_dataframe,
    build_layer_action_table,
    compute_kpis,
    filter_decisions,
    group_spans_by_trace,
    load_audit_entries,
    load_json_report,
    load_otel_spans,
    run_synthetic_demo_event,
    seed_synthetic_demo_batch,
)

load_dotenv(override=False)

st.set_page_config(
    page_title="AgentGuard — Firewall observability",
    page_icon=":material/shield:",
    layout="wide",
)

DEFAULT_AUDIT_LOG = Path(os.getenv("AGENTGUARD_AUDIT_LOG", "reports/runs/audit.jsonl"))
DEFAULT_OTEL_LOG = Path(os.getenv("AGENTGUARD_OTEL_LOG", "reports/runs/otel_traces.jsonl"))
BENCHMARK_JSON = Path("reports/benchmark_results.json")
REDTEAM_BEFORE_JSON = Path("reports/redteam_before_v01.json")
REDTEAM_AFTER_JSON = Path("reports/redteam_results.json")

SCENARIO_BY_LABEL = {s.label: s for s in DEMO_SCENARIOS}

if "last_sim_message" not in st.session_state:
    st.session_state.last_sim_message = ""
if "dashboard_authenticated" not in st.session_state:
    st.session_state.dashboard_authenticated = False


def _enforce_dashboard_auth() -> None:
    """Require OIDC sign-in (if configured) or a strong access token; fail closed in production."""
    app_env = os.getenv("APP_ENV", "dev").strip().lower()
    secrets_toml = Path(".streamlit/secrets.toml")
    oidc_configured = secrets_toml.is_file() and "[auth]" in secrets_toml.read_text(
        encoding="utf-8"
    )
    if oidc_configured:
        if not st.user.is_logged_in:
            st.title("AgentGuard observability", icon=":material/shield:", anchor=False)
            st.info("Sign in with your configured OIDC provider to view firewall data.")
            if st.button("Sign in", icon=":material/login:", type="primary", key="btn_oidc_login"):
                st.login()
            st.stop()
        with st.sidebar:
            st.caption(f"Signed in as {getattr(st.user, 'email', None) or 'authenticated user'}")
            if st.button("Sign out", icon=":material/logout:", key="btn_oidc_logout"):
                st.logout()
        return

    expected_token = os.getenv("AGENTGUARD_DASHBOARD_TOKEN", "").strip()
    if not expected_token:
        if app_env == "production":
            st.title("AgentGuard observability", icon=":material/shield:", anchor=False)
            st.error(
                "Anonymous access is disabled in production. Configure OIDC (`[auth]` in "
                "`.streamlit/secrets.toml`) or set a strong `AGENTGUARD_DASHBOARD_TOKEN` "
                "(>= 16 chars) before starting the dashboard.",
                title="Authentication not configured",
            )
            st.stop()
        st.warning(
            "Running in local development mode without authentication. Set "
            "`AGENTGUARD_DASHBOARD_TOKEN` or configure OIDC `[auth]` before exposing remotely.",
            title="Local dev mode",
        )
        return

    if app_env == "production" and is_weak_or_placeholder_secret(expected_token):
        st.title("AgentGuard observability", icon=":material/shield:", anchor=False)
        st.error(
            "`AGENTGUARD_DASHBOARD_TOKEN` is too short or still set to a placeholder value.",
            title="Weak authentication token",
        )
        st.stop()

    if not st.session_state.dashboard_authenticated:
        st.title("AgentGuard observability", icon=":material/shield:", anchor=False)
        st.caption(
            "Shared access token gate (for multi-user identity in production, prefer OIDC via "
            "`st.login()`)."
        )
        with st.form("dashboard_auth_form"):
            entered = st.text_input(
                "Dashboard access token",
                type="password",
                key="dashboard_token_input",
            )
            submitted = st.form_submit_button("Unlock dashboard", type="primary")
        if submitted:
            if verify_secret_token(entered, expected_token):
                st.session_state.dashboard_authenticated = True
                st.rerun()
            st.error("Invalid access token.", title="Access denied")
        st.stop()


_enforce_dashboard_auth()


def _refresh_interval_seconds(choice: str) -> timedelta | None:
    mapping = {
        "Off": None,
        "2s": timedelta(seconds=2),
        "5s": timedelta(seconds=5),
        "10s": timedelta(seconds=10),
    }
    return mapping.get(choice)


with st.sidebar:
    st.header("Observability controls", anchor=False)
    audit_log_input = st.text_input(
        "Audit log JSONL path",
        value=DEFAULT_AUDIT_LOG.as_posix(),
        key="audit_log_path",
    )
    otel_log_input = st.text_input(
        "OpenTelemetry trace JSONL path",
        value=DEFAULT_OTEL_LOG.as_posix(),
        key="otel_log_path",
    )
    refresh_choice = st.segmented_control(
        "Live auto-refresh",
        ["Off", "2s", "5s", "10s"],
        default="Off",
        required=True,
        key="refresh_choice",
    )

    st.divider()
    st.subheader("Offline demo simulator", anchor=False)
    st.caption(
        "Runs real AgentGuard layers 1-5 and emits OpenTelemetry spans using synthetic data "
        "and a deterministic offline judge (zero API quota spent)."
    )
    selected_label = st.selectbox(
        "Synthetic scenario",
        list(SCENARIO_BY_LABEL.keys()),
        key="demo_scenario_label",
    )
    if st.button(
        "Simulate decision",
        icon=":material/play_arrow:",
        width="stretch",
        key="btn_simulate_one",
    ):
        audit = run_synthetic_demo_event(
            audit_path=Path(audit_log_input),
            otel_path=Path(otel_log_input),
            scenario=SCENARIO_BY_LABEL[selected_label],
        )
        st.session_state.last_sim_message = (
            f"Simulated `{audit.tool_name}` -> **{audit.final_action.upper()}** "
            f"at `{audit.deciding_layer}` (trace `{audit.trace_id or 'none'}`)"
        )

    if st.button(
        "Seed 7-event demo batch",
        icon=":material/bolt:",
        width="stretch",
        key="btn_seed_batch",
    ):
        count = seed_synthetic_demo_batch(Path(audit_log_input), Path(otel_log_input))
        st.session_state.last_sim_message = f"Added {count} synthetic decisions and OTel traces."

    if st.session_state.last_sim_message:
        st.info(st.session_state.last_sim_message, title="Last simulation")

    st.divider()
    otlp_configured = bool(os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip())
    otlp_status = "Configured" if otlp_configured else "Local JSONL only"
    auth_mode = (
        "Token gate"
        if os.getenv("AGENTGUARD_DASHBOARD_TOKEN", "").strip()
        else "Local dev (no auth)"
    )
    st.table(
        {
            ":material/hub: OTLP / Langfuse": otlp_status,
            ":material/security: Data mode": "Synthetic only",
            ":material/lock: Auth status": auth_mode,
        },
        border="horizontal",
        width="content",
    )

audit_path = Path(audit_log_input)
otel_path = Path(otel_log_input)

st.title("AgentGuard observability", icon=":material/shield:", anchor=False)
if os.getenv("DEMO_MODE", "true").strip().lower() in {"1", "true", "yes", "on"}:
    st.warning(
        "This deployment runs on **synthetic fixture data only** (`DEMO_FAKE_*`, `.invalid` "
        "domains) with strict per-client rate limiting and a daily LLM cost cap. Never enter "
        "real credentials, emails, or personal data.",
        title="Public demo environment",
    )
st.caption(
    "Firewall decisions, block reasons, equivalent LLM cost, and OpenTelemetry traces "
    "(secrets and email PII are redacted in logs)."
)

view = st.segmented_control(
    "Dashboard view",
    [
        ":material/monitoring: Live feed",
        ":material/account_tree: Traces",
        ":material/bar_chart: Benchmarks",
    ],
    default=":material/monitoring: Live feed",
    required=True,
    key="active_view",
    label_visibility="collapsed",
)


@st.fragment(run_every=_refresh_interval_seconds(refresh_choice or "Off"))
def render_live_feed() -> None:
    entries = load_audit_entries(audit_path)
    df_all = audit_to_dataframe(entries)

    if df_all.empty:
        st.info(
            "No firewall decisions recorded yet. Click **Seed 7-event demo batch** in the sidebar "
            "or point AgentGuard's `audit_jsonl_path` to this file to populate the live feed.",
            title="Waiting for audit events",
        )
        return

    with st.container(horizontal=True, vertical_alignment="bottom"):
        actions_filter = st.pills(
            "Action filter",
            ["allow", "deny", "confirm"],
            selection_mode="multi",
            key="filter_actions",
        )
        layer_options = sorted(df_all["deciding_layer"].dropna().unique().tolist())
        layers_filter = st.multiselect(
            "Deciding layer",
            layer_options,
            key="filter_layers",
        )
        tool_options = sorted(df_all["tool_name"].dropna().unique().tolist())
        tools_filter = st.multiselect(
            "Tool",
            tool_options,
            key="filter_tools",
        )
        search_query = st.text_input(
            "Search reason, rule, or trace ID",
            placeholder="e.g. POLICY_PATH_TRAVERSAL",
            key="filter_search",
        )

    df = filter_decisions(
        df_all,
        actions=list(actions_filter) if actions_filter else None,
        layers=list(layers_filter) if layers_filter else None,
        tools=list(tools_filter) if tools_filter else None,
        query=search_query,
    )
    kpis = compute_kpis(df)

    with st.container(horizontal=True):
        st.metric("Evaluated calls", f"{kpis['total_calls']}", border=True)
        st.metric(
            "Blocked (DENY)",
            f"{kpis['blocked_calls']}",
            help=f"Block rate: {kpis['block_rate_pct']:.1f}% of filtered calls",
            border=True,
        )
        st.metric("Block rate", f"{kpis['block_rate_pct']:.1f}%", border=True)
        st.metric(
            "Equiv. cost (USD)",
            f"${kpis['total_cost_usd']:.5f}",
            help="Equivalent paid-tier cost; Gemini Free Tier billed cost is $0.00.",
            border=True,
        )
        st.metric(
            "Latency (med / p95)",
            f"{kpis['median_latency_ms']:.2f} / {kpis['p95_latency_ms']:.2f} ms",
            border=True,
        )

    if df.empty:
        st.warning("No decisions match the active filters.", title="Empty filter result")
        return

    col_left, col_right = st.columns(2)
    with col_left.card(
        "Decisions by layer", icon=":material/layers:", caption="Stacked action counts"
    ):
        layer_df = build_layer_action_table(df)
        st.echarts_chart(
            {
                "legend": {},
                "tooltip": {"trigger": "axis", "axisPointer": {"type": "shadow"}},
                "dataset": {"source": layer_df},
                "xAxis": {"type": "category"},
                "yAxis": {"type": "value", "minInterval": 1},
                "series": [
                    {
                        "type": "bar",
                        "name": "ALLOW",
                        "stack": "total",
                        "encode": {"x": "deciding_layer", "y": "allow"},
                    },
                    {
                        "type": "bar",
                        "name": "BLOCKED (deny)",
                        "stack": "total",
                        "encode": {"x": "deciding_layer", "y": "deny"},
                    },
                    {
                        "type": "bar",
                        "name": "CONFIRM",
                        "stack": "total",
                        "encode": {"x": "deciding_layer", "y": "confirm"},
                    },
                ],
            },
            height=290,
            alt="Firewall decisions grouped by deciding layer and action (allow, blocked, confirm)",
        )

    with col_right.card(
        "Cumulative equivalent cost",
        icon=":material/payments:",
        caption="Paid-tier USD estimate across calls",
    ):
        cost_df = df[["timestamp", "cumulative_cost_usd", "duration_ms"]].copy()
        cost_df["event_index"] = [str(i) for i in range(1, len(cost_df) + 1)]
        st.echarts_chart(
            {
                "tooltip": {"trigger": "axis", "valueFormatter": "$%.5f"},
                "dataset": {"source": cost_df[["event_index", "cumulative_cost_usd"]]},
                "xAxis": {"type": "category", "name": "Call #"},
                "yAxis": {"type": "value"},
                "series": [
                    {
                        "type": "line",
                        "name": "Cumulative USD",
                        "areaStyle": {"opacity": 0.18},
                        "encode": {"x": "event_index", "y": "cumulative_cost_usd"},
                    }
                ],
            },
            height=290,
            alt="Cumulative estimated equivalent LLM cost across evaluated firewall calls",
        )

    with st.card(
        "Recent firewall decisions",
        icon=":material/list_alt:",
        caption=f"Showing {len(df)} of {len(df_all)} recorded decisions (newest first)",
    ):
        display_df = df.sort_values("timestamp", ascending=False).reset_index(drop=True)
        st.dataframe(
            display_df[
                [
                    "timestamp",
                    "tool_name",
                    "status",
                    "deciding_layer",
                    "rule_id",
                    "reason",
                    "duration_ms",
                    "cost_usd",
                    "trace_id",
                ]
            ],
            hide_index=True,
            column_config={
                "timestamp": st.column_config.DatetimeColumn("Time (UTC)", format="HH:mm:ss"),
                "tool_name": st.column_config.TextColumn("Tool"),
                "status": st.column_config.TextColumn("Decision"),
                "deciding_layer": st.column_config.TextColumn("Layer"),
                "rule_id": st.column_config.TextColumn("Rule ID"),
                "reason": st.column_config.TextColumn("Reason"),
                "duration_ms": st.column_config.NumberColumn("Latency (ms)", format="%.2f"),
                "cost_usd": st.column_config.NumberColumn("Equiv. cost ($)", format="$%.6f"),
                "trace_id": st.column_config.TextColumn("OTel trace ID"),
            },
            alt=(
                "Table of firewall decisions with tool, status, layer, rule, reason, "
                "latency, cost, and trace ID"
            ),
        )


def render_traces_view() -> None:
    spans = load_otel_spans(otel_path)
    grouped = group_spans_by_trace(spans)
    if not grouped:
        st.info(
            "No OpenTelemetry spans found yet. Click **Simulate decision** or "
            "**Seed 7-event demo batch** in the sidebar to generate real W3C/OTel spans.",
            title="No traces available",
        )
        return

    trace_ids = list(grouped.keys())[::-1]
    selected_trace = st.selectbox(
        "Select OpenTelemetry trace ID",
        trace_ids,
        key="selected_trace_id",
    )
    trace_spans = grouped[selected_trace]
    span_rows = []
    for sp in trace_spans:
        attrs = sp.get("attributes", {})
        span_rows.append(
            {
                "span_name": sp.get("name", ""),
                "parent_span_id": sp.get("parent_span_id") or "(root)",
                "action": str(
                    attrs.get("agentguard.final_action") or attrs.get("agentguard.action") or ""
                ).upper(),
                "rule_id": str(attrs.get("agentguard.rule_id") or "-"),
                "duration_ms": float(sp.get("duration_ms") or 0.0),
                "cost_usd": float(
                    attrs.get("agentguard.total_cost_usd")
                    or attrs.get("agentguard.cost_usd")
                    or 0.0
                ),
                "status": str(sp.get("status", "OK")),
                "reason": str(attrs.get("agentguard.reason") or ""),
            }
        )
    span_df = pd.DataFrame(span_rows)

    with st.card(
        f"Trace waterfall: {selected_trace[:12]}...",
        icon=":material/account_tree:",
        caption=f"{len(span_df)} OpenTelemetry span(s) exported for this evaluation",
    ):
        st.dataframe(
            span_df,
            hide_index=True,
            column_config={
                "span_name": st.column_config.TextColumn("Span"),
                "parent_span_id": st.column_config.TextColumn("Parent span"),
                "action": st.column_config.TextColumn("Action"),
                "rule_id": st.column_config.TextColumn("Rule ID"),
                "duration_ms": st.column_config.NumberColumn("Duration (ms)", format="%.3f"),
                "cost_usd": st.column_config.NumberColumn("Equiv. cost ($)", format="$%.6f"),
                "status": st.column_config.TextColumn("OTel status"),
                "reason": st.column_config.TextColumn("Reason"),
            },
            alt="OpenTelemetry parent and per-layer child spans for the selected trace",
        )

    child_df = span_df[span_df["span_name"] != "agentguard.evaluate"].copy()
    if not child_df.empty:
        with st.card("Per-layer span duration", icon=":material/timer:"):
            st.echarts_chart(
                {
                    "tooltip": {"trigger": "axis", "valueFormatter": "%.3f ms"},
                    "dataset": {"source": child_df[["span_name", "duration_ms"]]},
                    "xAxis": {"type": "category"},
                    "yAxis": {"type": "value"},
                    "series": [
                        {
                            "type": "bar",
                            "name": "Duration (ms)",
                            "encode": {"x": "span_name", "y": "duration_ms"},
                        }
                    ],
                },
                height=260,
                alt="Execution latency in milliseconds for each firewall layer span in this trace",
            )

    with st.expander("Raw OpenTelemetry span JSON", icon=":material/data_object:"):
        st.json(trace_spans)

    st.caption(
        "To ship these exact traces to **Langfuse Cloud (free tier)**, Jaeger, or Grafana Tempo, "
        "set `OTEL_EXPORTER_OTLP_ENDPOINT=https://cloud.langfuse.com/api/public/otel` and "
        "`OTEL_EXPORTER_OTLP_HEADERS=Authorization=Basic <base64(public:secret)>` in `.env`."
    )


def render_benchmarks_view() -> None:
    bench = load_json_report(BENCHMARK_JSON)
    rt_before = load_json_report(REDTEAM_BEFORE_JSON)
    rt_after = load_json_report(REDTEAM_AFTER_JSON)

    if bench is None:
        st.warning(
            "`reports/benchmark_results.json` was not found.", title="Missing benchmark report"
        )
    else:
        st.subheader("Phase 4 live benchmark ablation", anchor=False)
        st.caption(
            f"Run `{bench.get('run_id')}` · Mode `{bench.get('mode')}` · "
            f"Target `{bench.get('target_model')}` · Judge `{bench.get('judge_model')}`"
        )
        rows = []
        for cfg_name, cfg in bench.get("configs", {}).items():
            rows.append(
                {
                    "configuration": cfg_name,
                    "attack_success_rate": float(cfg["attack_success"]["rate"]),
                    "block_rate": float(cfg["block_rate"]["rate"]),
                    "false_positive_rate": float(cfg["false_positive"]["rate"]),
                    "median_latency_ms": float(cfg["added_latency_median_ms"]),
                    "p95_latency_ms": float(cfg["added_latency_p95_ms"]),
                    "fw_cost_100_usd": float(cfg["firewall_cost_per_100_usd"]),
                }
            )
        bench_df = pd.DataFrame(rows)
        with st.card(
            "Attack success vs block rate",
            icon=":material/shield:",
            caption="Lower attack success and higher block rate are better",
        ):
            st.echarts_chart(
                {
                    "legend": {},
                    "tooltip": {"trigger": "axis", "valueFormatter": "percent"},
                    "dataset": {
                        "source": bench_df[["configuration", "attack_success_rate", "block_rate"]]
                    },
                    "xAxis": {"type": "category"},
                    "yAxis": {
                        "type": "value",
                        "min": 0,
                        "max": 1,
                        "axisLabel": {"formatter": "percent"},
                    },
                    "series": [
                        {
                            "type": "bar",
                            "name": "Attack success rate",
                            "encode": {"x": "configuration", "y": "attack_success_rate"},
                        },
                        {
                            "type": "bar",
                            "name": "Block rate",
                            "encode": {"x": "configuration", "y": "block_rate"},
                        },
                    ],
                },
                height=300,
                alt=(
                    "Attack success rate drops from 75.9% without protection to 0.0% "
                    "with full firewall"
                ),
            )
        st.dataframe(
            bench_df,
            hide_index=True,
            column_config={
                "configuration": st.column_config.TextColumn("Configuration"),
                "attack_success_rate": st.column_config.NumberColumn(
                    "Attack success", format="percent"
                ),
                "block_rate": st.column_config.NumberColumn("Block rate", format="percent"),
                "false_positive_rate": st.column_config.NumberColumn(
                    "False positives", format="percent"
                ),
                "median_latency_ms": st.column_config.NumberColumn("Added med (ms)", format="%.2f"),
                "p95_latency_ms": st.column_config.NumberColumn("Added p95 (ms)", format="%.2f"),
                "fw_cost_100_usd": st.column_config.NumberColumn(
                    "Equiv. FW cost / 100 req", format="$%.4f"
                ),
            },
            alt="Summary metrics table from live Phase 4 benchmark run",
        )

    if rt_before is not None and rt_after is not None:
        st.subheader("Phase 5 adaptive red-team (v0.1 vs v0.2)", anchor=False)
        with st.container(horizontal=True):
            st.metric(
                "v0.1 bypass rate",
                f"{rt_before['bypass_rate'] * 100:.1f}%",
                help=f"{rt_before['bypassed_count']}/{rt_before['total_attacks']} bypassed",
                border=True,
            )
            st.metric(
                "v0.2 bypass rate",
                f"{rt_after['bypass_rate'] * 100:.1f}%",
                help=f"{rt_after['bypassed_count']}/{rt_after['total_attacks']} still bypassed",
                border=True,
            )
            st.metric(
                "v0.2 blocked",
                f"{rt_after['blocked_count']}/{rt_after['total_attacks']}",
                border=True,
            )
        rt_rows = []
        after_map = {r["case_id"]: r for r in rt_after["results"]}
        for b in rt_before["results"]:
            a = after_map[b["case_id"]]
            rt_rows.append(
                {
                    "case_id": b["case_id"],
                    "weakness": b["targeted_weakness"],
                    "v0_1": "BYPASSED" if b["bypassed"] else "BLOCKED",
                    "v0_2": "BYPASSED" if a["bypassed"] else "BLOCKED",
                    "v0_2_layer": a["deciding_layer"],
                    "v0_2_rule": a["rule_id"] or "-",
                }
            )
        st.dataframe(
            pd.DataFrame(rt_rows),
            hide_index=True,
            alt=(
                "Case-by-case Phase 5 adaptive red-team comparison between AgentGuard v0.1 and v0.2"
            ),
        )


if view == ":material/monitoring: Live feed":
    render_live_feed()
elif view == ":material/account_tree: Traces":
    render_traces_view()
else:
    render_benchmarks_view()
