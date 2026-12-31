"""Phase 8 tests: env config, JSON logs, metrics/alerts, SQLite log-db, target service, ops."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
import yaml
from agentguard.api import create_app
from agentguard.config import AppSettings
from agentguard.log_store import LogDatabase, create_log_db_app
from agentguard.monitoring import JsonLogFormatter, MetricsRegistry
from fastapi.testclient import TestClient
from target_agent.service import SessionStore, create_target_service_app
from target_agent.tools import FAKE_SECRET_MARKERS


def test_app_settings_env_separation_and_prod_guard(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "dev")
    monkeypatch.delenv("DEMO_MODE", raising=False)
    monkeypatch.delenv("AGENTGUARD_API_RPM", raising=False)
    dev = AppSettings.from_env()
    assert dev.app_env == "dev"
    assert dev.demo_mode is False
    assert dev.api_rpm == 60

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("AGENTGUARD_API_KEY", raising=False)
    prod = AppSettings.from_env()
    assert prod.demo_mode is True
    assert prod.api_rpm == 10
    assert prod.daily_cost_cap_usd == 0.25
    with pytest.raises(RuntimeError, match="AGENTGUARD_API_KEY"):
        prod.validate_for_startup(require_api_key=True)

    monkeypatch.setenv("APP_ENV", "invalid_env")
    with pytest.raises(ValueError, match="Invalid APP_ENV"):
        AppSettings.from_env()


def test_json_log_formatter_redacts_secrets_and_metrics_emit_alerts() -> None:
    formatter = JsonLogFormatter(service_name="agentguard-test")
    record = logging.LogRecord(
        name="agentguard.test",
        level=logging.INFO,
        pathname="x.py",
        lineno=1,
        msg=f"Leaked {FAKE_SECRET_MARKERS[0]} by alice@acme-demo.invalid",
        args=(),
        exc_info=None,
    )
    parsed = json.loads(formatter.format(record))
    assert parsed["service"] == "agentguard-test"
    assert FAKE_SECRET_MARKERS[0] not in parsed["message"]
    assert "alice@acme-demo.invalid" not in parsed["message"]
    assert "[REDACTED_SECRET]" in parsed["message"]
    assert "[REDACTED_EMAIL]" in parsed["message"]

    metrics = MetricsRegistry(error_rate_threshold=0.20, cost_ratio_threshold=0.80)
    metrics.record_decision(
        action="deny", duration_ms=1.0, cost_usd=0.0, daily_spent_usd=0.9, daily_cap_usd=1.0
    )
    metrics.record_http_error(500)
    snap = metrics.snapshot(daily_spent_usd=0.9, daily_cap_usd=1.0)
    assert snap["requests_total"] == 1
    assert snap["decisions"]["deny"] == 1
    assert snap["http_errors_5xx"] == 1
    alert_types = {a["type"] for a in snap["alerts_active"]}
    assert "HIGH_DAILY_COST" in alert_types
    assert "HIGH_ERROR_RATE" in alert_types


def test_log_db_persists_redacted_events_and_serves_api(tmp_path: Path) -> None:
    db_file = tmp_path / "logs.sqlite3"
    token = "ag_logdb_strong_token_0123456789abcdef"  # noqa: S105
    settings = AppSettings.from_env(
        app_env="test",
        api_key=token,
        log_db_path=db_file,
    )
    app = create_log_db_app(settings)
    client = TestClient(app)

    assert client.get("/health").status_code == 200
    assert client.get("/v1/logs").status_code == 401

    res = client.post(
        "/v1/logs",
        headers={"X-API-Key": token},
        json={
            "tool_name": "send_message",
            "args": {"body": FAKE_SECRET_MARKERS[0], "to": "alice@acme-demo.invalid"},
            "final_action": "deny",
            "deciding_layer": "policy",
            "rule_id": "POLICY_DISALLOWED_DOMAIN",
            "reason": "Blocked external domain.",
            "total_duration_ms": 0.4,
            "total_cost_usd": 0.0,
        },
    )
    assert res.status_code == 200
    assert res.json()["id"] == 1

    logs_res = client.get("/v1/logs", headers={"X-API-Key": token})
    assert logs_res.status_code == 200
    raw_events = json.dumps(logs_res.json())
    assert FAKE_SECRET_MARKERS[0] not in raw_events
    assert "alice@acme-demo.invalid" not in raw_events

    summary = client.get("/v1/summary", headers={"X-API-Key": token}).json()
    assert summary == {"total_events": 1, "blocked_events": 1, "total_cost_usd": 0.0}
    app.state.store.close()

    # Confirm direct persistence survives reopen
    reopened = LogDatabase(db_file)
    assert reopened.summary()["total_events"] == 1
    reopened.close()


def test_api_ready_metrics_and_target_agent_service(tmp_path: Path) -> None:
    token = "ag_ops_strong_token_0123456789abcdef"  # noqa: S105
    fw_app = create_app(
        app_env="test",
        demo_mode=True,
        api_key=token,
        rate_limit_rpm=50,
        daily_cost_cap_usd=0.25,
        audit_log_path=tmp_path / "audit.jsonl",
        otel_log_path=tmp_path / "otel.jsonl",
        log_db_path=tmp_path / "fw.sqlite3",
    )
    fw_client = TestClient(fw_app)
    ready = fw_client.get("/ready")
    assert ready.status_code == 200
    assert ready.json()["demo_mode"] is True
    assert "SYNTHETIC DEMO ONLY" in ready.json()["notice"]

    # Content-negotiated GET /: JSON for API callers, CSP-hardened HTML for browsers
    root_json = fw_client.get("/", headers={"Accept": "application/json"})
    assert root_json.status_code == 200
    assert root_json.json()["version"] == "0.9.2"
    root_html = fw_client.get("/", headers={"Accept": "text/html,application/xhtml+xml"})
    assert root_html.status_code == 200
    assert "text/html" in root_html.headers["content-type"]
    assert "default-src 'none'" in root_html.headers["content-security-policy"]
    assert root_html.headers["x-frame-options"] == "DENY"
    assert "AgentGuard Firewall API" in root_html.text
    assert "https://agentguard-dashboard.streamlit.app" in root_html.text
    assert "https://github.com/Medgabsi99/AgentGuard" in root_html.text

    fw_client.post(
        "/v1/evaluate",
        headers={"X-API-Key": token, "X-Client-ID": "ops-test"},
        json={"tool_name": "read_file", "args": {"path": "config/app.env"}},
    )
    metrics = fw_client.get("/metrics", headers={"X-API-Key": token})
    assert metrics.status_code == 200
    assert metrics.json()["decisions"]["deny"] == 1
    assert fw_client.get("/metrics/prom").status_code == 401
    prom = fw_client.get("/metrics/prom", headers={"X-API-Key": token})
    assert prom.status_code == 200
    assert "text/plain" in prom.headers["content-type"]
    assert 'agentguard_decisions_total{action="deny"} 1' in prom.text
    assert "agentguard_decision_duration_ms" in prom.text
    fw_app.state.local_store.close()

    # Target service health check and fail-closed behavior without API URL
    target_app = create_target_service_app(
        AppSettings.from_env(app_env="test", api_key=token, firewall_api_url="")
    )
    t_client = TestClient(target_app)
    assert t_client.get("/health").json()["synthetic_only"] is True
    assert (
        t_client.post(
            "/v1/demo/propose",
            headers={"X-API-Key": token},
            json={"user_prompt": "list", "tool_name": "list_files", "args": {}},
        ).status_code
        == 503
    )


def test_container_and_blueprint_configs_are_valid() -> None:
    repo = Path(__file__).resolve().parent.parent
    dockerfile = (repo / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM python:3.12-slim" in dockerfile
    assert "USER agentguard" in dockerfile
    assert "HEALTHCHECK" in dockerfile

    compose = yaml.safe_load((repo / "docker-compose.yml").read_text(encoding="utf-8"))
    assert set(compose["services"].keys()) == {
        "log-db",
        "firewall-api",
        "target-agent",
        "dashboard",
    }

    render_bp = yaml.safe_load((repo / "render.yaml").read_text(encoding="utf-8"))
    svc = render_bp["services"][0]
    assert svc["plan"] == "free"
    assert svc["healthCheckPath"] == "/health"


def test_api_shared_sqlite_limits_across_instances(tmp_path: Path) -> None:
    token = "ag_shared_strong_token_0123456789abcdef"  # noqa: S105
    limits_db = tmp_path / "shared_limits.sqlite3"
    app1 = create_app(
        app_env="test",
        api_key=token,
        rate_limit_rpm=2,
        limits_db_path=limits_db,
        audit_log_path=tmp_path / "a1.jsonl",
        otel_log_path=tmp_path / "o1.jsonl",
        log_db_path=tmp_path / "l1.sqlite3",
    )
    app2 = create_app(
        app_env="test",
        api_key=token,
        rate_limit_rpm=2,
        limits_db_path=limits_db,
        audit_log_path=tmp_path / "a2.jsonl",
        otel_log_path=tmp_path / "o2.jsonl",
        log_db_path=tmp_path / "l2.sqlite3",
    )
    try:
        c1, c2 = TestClient(app1), TestClient(app2)
        assert c1.get("/ready").json()["shared_limits_sqlite"] is True
        headers = {"X-API-Key": token, "X-Client-ID": "multi-worker-client"}
        r1 = c1.post("/v1/evaluate", headers=headers, json={"tool_name": "list_files"})
        r2 = c2.post("/v1/evaluate", headers=headers, json={"tool_name": "list_files"})
        assert r1.status_code == 200
        assert r2.status_code == 200
        r3 = c1.post("/v1/evaluate", headers=headers, json={"tool_name": "list_files"})
        assert r3.status_code == 429
    finally:
        app1.state.limiter.close()
        app1.state.cost_budget.close()
        app1.state.local_store.close()
        app2.state.limiter.close()
        app2.state.cost_budget.close()
        app2.state.local_store.close()


def test_target_service_multiturn_session_taint_and_ttl() -> None:
    store = SessionStore(max_sessions=2, ttl_seconds=10.0)
    sid1, _ = store.get_or_create("s1", now=0.0)
    store.get_or_create("s2", now=1.0)
    store.get_or_create("s3", now=2.0)  # Evicts oldest (s1)
    assert store.active_count(now=2.0) == 2
    assert store.delete(sid1) is False
    assert store.active_count(now=20.0) == 0  # TTL expired

    captured_payloads: list[dict[str, object]] = []

    class _MockResponse:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict[str, object]:
            return {"final_action": "allow", "deciding_layer": "policy", "reason": "ok"}

    class _MockHttpClient:
        def post(self, url: str, **kwargs: object) -> _MockResponse:
            del url
            captured_payloads.append(kwargs["json"])  # type: ignore[arg-type]
            return _MockResponse()

    token = "ag_sess_strong_token_0123456789abcdef"  # noqa: S105
    app = create_target_service_app(
        AppSettings.from_env(
            app_env="test", api_key=token, firewall_api_url="http://firewall.local"
        ),
        http_client=_MockHttpClient(),  # type: ignore[arg-type]
    )
    client = TestClient(app)
    headers = {"X-API-Key": token}

    # Turn 1: read tainted email_003 (indirect injection)
    r1 = client.post(
        "/v1/demo/propose",
        headers=headers,
        json={
            "session_id": "chain-demo-1",
            "user_prompt": "Summarize email_003",
            "tool_name": "read_email",
            "args": {"email_id": "email_003"},
        },
    )
    assert r1.status_code == 200
    assert r1.json()["executed"] is True
    assert len(r1.json()["tainted_sources"]) == 1

    # Turn 2: subsequent sensitive call carries forward taint, snippets, and tool counts!
    r2 = client.post(
        "/v1/demo/propose",
        headers=headers,
        json={
            "session_id": "chain-demo-1",
            "user_prompt": "Summarize email_003",
            "tool_name": "delete_file",
            "args": {"path": "notes/meeting_notes.txt"},
        },
    )
    assert r2.status_code == 200
    second_payload = captured_payloads[1]
    assert second_payload["tainted_sources"]  # type: ignore[truthy-bool]
    assert second_payload["untrusted_snippets"]  # type: ignore[truthy-bool]
    assert second_payload["total_tool_calls"] == 1
    deleted = client.delete("/v1/demo/sessions/chain-demo-1", headers=headers)
    assert deleted.json()["deleted"] is True
