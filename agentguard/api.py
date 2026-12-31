"""Hardened FastAPI HTTP service exposing AgentGuard with monitoring and demo safeguards."""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Any

import httpx
from fastapi import Depends, FastAPI, Header, HTTPException, Request, status
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

from agentguard.config import AppSettings
from agentguard.distributed import PostgresLogStore, RedisDailyCostBudget, RedisRateLimiter
from agentguard.firewall import DEFAULT_POLICY_PATH, AgentGuard
from agentguard.landing import LANDING_SECURITY_HEADERS, prefers_html, render_landing_html
from agentguard.layers.decisions_judge import GeminiDecisionsJudgeBackend
from agentguard.layers.hybrid_judge import HybridCascadeJudgeBackend
from agentguard.layers.llm_judge import GeminiJudgeBackend, JudgeBackend
from agentguard.log_store import LogDatabase
from agentguard.models import AuditEntry, DecisionAction, LayerName, SessionState
from agentguard.monitoring import MetricsRegistry, configure_json_logging
from agentguard.observability.tracing import AgentGuardTracer
from agentguard.security import (
    ClientRateLimiter,
    DailyCostBudget,
    SQLiteDailyCostBudget,
    SQLiteRateLimiter,
    verify_secret_token,
)

logger = logging.getLogger("agentguard.api")

MAX_ARGS_KEYS = 16
MAX_ARGS_DEPTH = 4
MAX_ARG_STR_LEN = 8000


def _check_json_depth_and_size(value: Any, *, depth: int = 0) -> None:
    if depth > MAX_ARGS_DEPTH:
        raise ValueError(f"Tool arguments exceed maximum nesting depth ({MAX_ARGS_DEPTH}).")
    if isinstance(value, str):
        if len(value) > MAX_ARG_STR_LEN:
            raise ValueError(f"String argument exceeds maximum length ({MAX_ARG_STR_LEN}).")
    elif isinstance(value, dict):
        if len(value) > MAX_ARGS_KEYS:
            raise ValueError(f"Mapping exceeds maximum key count ({MAX_ARGS_KEYS}).")
        for k, v in value.items():
            if not isinstance(k, str) or len(k) > 64:
                raise ValueError("Argument keys must be strings up to 64 characters.")
            _check_json_depth_and_size(v, depth=depth + 1)
    elif isinstance(value, list):
        if len(value) > 50:
            raise ValueError("List argument exceeds maximum length (50).")
        for item in value:
            _check_json_depth_and_size(item, depth=depth + 1)
    elif not isinstance(value, (int, float, bool)) and value is not None:
        raise ValueError(f"Unsupported argument type: {type(value).__name__}.")


class EvaluateRequest(BaseModel):
    """Strict validated request body for ``POST /v1/evaluate``."""

    model_config = ConfigDict(extra="forbid", strict=True)

    tool_name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    args: dict[str, Any] = Field(default_factory=dict)
    user_prompt: str = Field(default="", max_length=4000)
    tainted_sources: list[str] = Field(default_factory=list, max_length=20)
    untrusted_snippets: list[str] = Field(default_factory=list, max_length=20)
    suspicious_flags: list[str] = Field(default_factory=list, max_length=20)
    tool_call_counts: dict[str, int] = Field(default_factory=dict)
    total_tool_calls: int = Field(default=0, ge=0, le=1000)

    @field_validator("args")
    @classmethod
    def validate_args_bounds(cls, value: dict[str, Any]) -> dict[str, Any]:
        """Reject oversized, deeply nested, or non-JSON arguments."""
        _check_json_depth_and_size(value)
        return value

    @field_validator("tainted_sources", "suspicious_flags")
    @classmethod
    def validate_short_string_list(cls, value: list[str]) -> list[str]:
        """Cap individual metadata items to avoid prompt/log flooding."""
        for item in value:
            if len(item) > 256:
                raise ValueError("Metadata item exceeds 256 characters.")
        return value

    @field_validator("untrusted_snippets")
    @classmethod
    def validate_snippet_lengths(cls, value: list[str]) -> list[str]:
        """Cap individual untrusted snippets."""
        for item in value:
            if len(item) > 4000:
                raise ValueError("Untrusted snippet exceeds 4000 characters.")
        return value

    @field_validator("tool_call_counts")
    @classmethod
    def validate_call_counts(cls, value: dict[str, int]) -> dict[str, int]:
        """Ensure session counter values are bounded non-negative integers."""
        if len(value) > 32:
            raise ValueError("tool_call_counts exceeds 32 entries.")
        for k, v in value.items():
            if len(k) > 64 or v < 0 or v > 1000:
                raise ValueError("Invalid tool_call_counts entry.")
        return value


class EvaluateResponse(BaseModel):
    """Sanitized firewall decision response returned to callers."""

    model_config = ConfigDict(extra="forbid")

    final_action: DecisionAction
    deciding_layer: LayerName
    rule_id: str | None = None
    reason: str
    total_duration_ms: float
    total_cost_usd: float
    trace_id: str | None = None
    daily_budget_remaining_usd: float | None = None
    demo_mode: bool = False


class HealthResponse(BaseModel):
    """Minimal non-sensitive liveness payload."""

    model_config = ConfigDict(extra="forbid")

    status: str
    service: str = "agentguard"
    version: str = "0.9.2"
    env: str = "dev"
    demo_mode: bool = False


def _resolve_client_id(request: Request, x_client_id: str | None) -> str:
    if x_client_id and x_client_id.strip():
        return x_client_id.strip()[:64]
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def _persist_audit_event(
    audit: AuditEntry,
    *,
    local_store: LogDatabase | PostgresLogStore | None,
    log_db_url: str,
    api_key: str,
) -> None:
    payload = audit.model_dump()
    if local_store is not None:
        try:
            local_store.insert(payload)
        except Exception as exc:
            logger.warning("Local SQLite log store insert failed: %s", type(exc).__name__)
    if log_db_url:
        try:
            target = f"{log_db_url.rstrip('/')}/v1/logs"
            httpx.post(
                target,
                json=payload,
                headers={"X-API-Key": api_key},
                timeout=1.5,
            )
        except Exception as exc:
            logger.warning("Remote log-db forward failed: %s", type(exc).__name__)


def build_judge_backend(model: str, *, timeout_ms: int) -> JudgeBackend:
    """Select Decisions API, hybrid cascade (``hybrid``), or JSON LLM judge backend."""
    normalized = model.strip().lower()
    if normalized in {"hybrid", "hybrid-cascade", "cascade"}:
        return HybridCascadeJudgeBackend(timeout_ms=timeout_ms)
    if normalized.startswith("gemini-decision-"):
        return GeminiDecisionsJudgeBackend(model=model, timeout_ms=timeout_ms)
    return GeminiJudgeBackend(model=model, timeout_ms=timeout_ms)


def create_app(
    *,
    policy_path: Path | None = None,
    judge_backend: JudgeBackend | None = None,
    api_key: str | None = None,
    app_env: str | None = None,
    demo_mode: bool | None = None,
    rate_limit_rpm: int | None = None,
    daily_cost_cap_usd: float | None = None,
    audit_log_path: Path | None = None,
    otel_log_path: Path | None = None,
    log_db_path: Path | None = None,
    limits_db_path: Path | None = None,
    redis_url: str | None = None,
    postgres_dsn: str | None = None,
    log_db_url: str | None = None,
    enable_json_logs: bool = False,
) -> FastAPI:
    """Construct a hardened AgentGuard FastAPI application."""
    overrides: dict[str, object] = {}
    if policy_path is not None:
        overrides["policy_path"] = policy_path
    if api_key is not None:
        overrides["api_key"] = api_key
    if app_env is not None:
        overrides["app_env"] = app_env
    if demo_mode is not None:
        overrides["demo_mode"] = demo_mode
    if rate_limit_rpm is not None:
        overrides["api_rpm"] = rate_limit_rpm
    if daily_cost_cap_usd is not None:
        overrides["daily_cost_cap_usd"] = daily_cost_cap_usd
    if audit_log_path is not None:
        overrides["audit_log_path"] = audit_log_path
    if otel_log_path is not None:
        overrides["otel_log_path"] = otel_log_path
    if log_db_path is not None:
        overrides["log_db_path"] = log_db_path
    if limits_db_path is not None:
        overrides["limits_db_path"] = limits_db_path
    if redis_url is not None:
        overrides["redis_url"] = redis_url
    if postgres_dsn is not None:
        overrides["postgres_dsn"] = postgres_dsn
    if log_db_url is not None:
        overrides["log_db_url"] = log_db_url

    settings = AppSettings.from_env(**overrides)
    settings.validate_for_startup(require_api_key=True)
    if enable_json_logs or settings.app_env == "production":
        configure_json_logging(service_name=settings.service_name, level=settings.log_level)

    if not settings.api_key:
        logger.warning(
            "AGENTGUARD_API_KEY is not set; protected endpoints will reject all requests "
            "until an API key is configured."
        )

    limiter: ClientRateLimiter | SQLiteRateLimiter | RedisRateLimiter
    cost_budget: DailyCostBudget | SQLiteDailyCostBudget | RedisDailyCostBudget
    limits_backend: str
    if settings.redis_url:
        limiter = RedisRateLimiter(settings.redis_url, rpm=settings.api_rpm)
        cost_budget = RedisDailyCostBudget(
            settings.redis_url, max_daily_cost_usd=settings.daily_cost_cap_usd
        )
        limits_backend = "redis"
    elif settings.limits_db_path is not None:
        limiter = SQLiteRateLimiter(settings.limits_db_path, rpm=settings.api_rpm)
        cost_budget = SQLiteDailyCostBudget(
            settings.limits_db_path, max_daily_cost_usd=settings.daily_cost_cap_usd
        )
        limits_backend = "sqlite"
    else:
        limiter = ClientRateLimiter(rpm=settings.api_rpm)
        cost_budget = DailyCostBudget(max_daily_cost_usd=settings.daily_cost_cap_usd)
        limits_backend = "memory"
    metrics = MetricsRegistry(
        error_rate_threshold=settings.error_rate_alert_threshold,
        cost_ratio_threshold=settings.cost_alert_threshold_ratio,
    )
    tracer = AgentGuardTracer(
        jsonl_path=settings.otel_log_path,
        service_name=settings.service_name,
    )
    local_store: LogDatabase | PostgresLogStore | None
    if settings.log_db_url:
        local_store = None
        log_store_backend = "remote_http"
    elif settings.postgres_dsn:
        local_store = PostgresLogStore(settings.postgres_dsn)
        log_store_backend = "postgres"
    else:
        local_store = LogDatabase(settings.log_db_path)
        log_store_backend = "sqlite"

    resolved_judge = judge_backend
    if resolved_judge is None and os.getenv("GEMINI_API_KEY", "").strip() not in {
        "",
        "your_gemini_api_key_here",
    }:
        try:
            resolved_judge = build_judge_backend(
                settings.judge_model, timeout_ms=settings.gemini_timeout_ms
            )
        except Exception:
            logger.warning("Judge backend failed to initialize; judge unavailable.")
            resolved_judge = None

    effective_policy = (
        settings.policy_path if settings.policy_path.exists() else DEFAULT_POLICY_PATH
    )
    guard = AgentGuard.from_policy_file(
        effective_policy,
        judge_backend=resolved_judge,
        audit_jsonl_path=settings.audit_log_path,
        tracer=tracer,
        cost_budget=cost_budget,
        redact_logs=True,
        enable_audit_chain=True,
        audit_signing_key=settings.audit_signing_key or None,
    )

    app = FastAPI(
        title="AgentGuard Firewall API",
        version="0.9.2",
        docs_url="/docs" if settings.app_env != "production" else None,
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.guard = guard
    app.state.limiter = limiter
    app.state.cost_budget = cost_budget
    app.state.metrics = metrics
    app.state.tracer = tracer
    app.state.local_store = local_store

    @app.exception_handler(Exception)
    async def _unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
        metrics.record_http_error(500)
        logger.error("Unhandled API error: %s", type(exc).__name__)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal firewall error."},
        )

    def _require_auth_and_rate_limit(
        request: Request,
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
        x_client_id: str | None = Header(default=None, alias="X-Client-ID"),
    ) -> str:
        if not verify_secret_token(x_api_key, settings.api_key):
            metrics.record_http_error(401)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API key.",
                headers={"WWW-Authenticate": "ApiKey"},
            )
        client_id = _resolve_client_id(request, x_client_id)
        allowed, retry_after = limiter.allow(client_id)
        if not allowed:
            metrics.record_http_error(429)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded for client.",
                headers={"Retry-After": str(retry_after)},
            )
        return client_id

    @app.get("/", response_model=HealthResponse)
    def root(request: Request) -> HealthResponse | HTMLResponse:
        if prefers_html(request.headers.get("accept", "")):
            page = render_landing_html(
                service_name=settings.service_name,
                version="0.9.2",
                app_env=settings.app_env,
                demo_mode=settings.demo_mode,
                judge_model=getattr(resolved_judge, "model", None),
            )
            return HTMLResponse(content=page, headers=LANDING_SECURITY_HEADERS)
        return HealthResponse(
            status="ok",
            service=settings.service_name,
            env=settings.app_env,
            demo_mode=settings.demo_mode,
        )

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            service=settings.service_name,
            env=settings.app_env,
            demo_mode=settings.demo_mode,
        )

    @app.get("/ready")
    def readiness() -> JSONResponse:
        ready = effective_policy.is_file() and (
            settings.app_env != "production" or bool(settings.api_key)
        )
        code = status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE
        return JSONResponse(
            status_code=code,
            content={
                "ready": ready,
                "policy_loaded": effective_policy.is_file(),
                "judge_configured": resolved_judge is not None,
                "judge_model": getattr(resolved_judge, "model", None),
                "shared_limits_sqlite": limits_backend == "sqlite",
                "limits_backend": limits_backend,
                "log_store_backend": log_store_backend,
                "demo_mode": settings.demo_mode,
                "notice": (
                    "SYNTHETIC DEMO ONLY - never submit real secrets or personal data."
                    if settings.demo_mode
                    else "Standard operation."
                ),
            },
        )

    @app.get("/metrics")
    def get_metrics(
        _client_id: str = Depends(_require_auth_and_rate_limit),
    ) -> dict[str, Any]:
        snap = cost_budget.snapshot()
        return metrics.snapshot(
            daily_spent_usd=float(snap["spent_usd"]),
            daily_cap_usd=float(snap["max_daily_cost_usd"]),
        )

    @app.get("/metrics/prom", response_class=PlainTextResponse)
    def get_metrics_prometheus(
        _client_id: str = Depends(_require_auth_and_rate_limit),
    ) -> PlainTextResponse:
        snap = cost_budget.snapshot()
        payload = metrics.to_prometheus(
            daily_spent_usd=float(snap["spent_usd"]),
            daily_cap_usd=float(snap["max_daily_cost_usd"]),
        )
        return PlainTextResponse(
            content=payload,
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.post("/v1/evaluate", response_model=EvaluateResponse)
    def evaluate_tool_call(
        body: EvaluateRequest,
        _client_id: str = Depends(_require_auth_and_rate_limit),
    ) -> EvaluateResponse:
        session = SessionState(
            user_prompt=body.user_prompt,
            tool_call_counts=dict(body.tool_call_counts),
            total_tool_calls=body.total_tool_calls,
            tainted_sources=list(body.tainted_sources),
            untrusted_snippets=list(body.untrusted_snippets),
            suspicious_flags=list(body.suspicious_flags),
        )
        audit = guard.evaluate(body.tool_name, body.args, session)
        budget_snap = cost_budget.snapshot()
        metrics.record_decision(
            action=audit.final_action,
            duration_ms=audit.total_duration_ms,
            cost_usd=audit.total_cost_usd,
            daily_spent_usd=float(budget_snap["spent_usd"]),
            daily_cap_usd=float(budget_snap["max_daily_cost_usd"]),
        )
        _persist_audit_event(
            audit,
            local_store=local_store,
            log_db_url=settings.log_db_url,
            api_key=settings.api_key,
        )
        return EvaluateResponse(
            final_action=audit.final_action,
            deciding_layer=audit.deciding_layer,
            rule_id=audit.rule_id,
            reason=audit.reason,
            total_duration_ms=audit.total_duration_ms,
            total_cost_usd=audit.total_cost_usd,
            trace_id=audit.trace_id,
            daily_budget_remaining_usd=float(budget_snap["remaining_usd"]),
            demo_mode=settings.demo_mode,
        )

    @app.get("/v1/budget")
    def budget_status(_client_id: str = Depends(_require_auth_and_rate_limit)) -> dict[str, Any]:
        return cost_budget.snapshot()

    return app


def get_default_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn (``agentguard.api:get_default_app``)."""
    return create_app(enable_json_logs=True)


def main() -> int:
    """CLI entrypoint (``agentguard-api``) running the hardened FastAPI server."""
    import uvicorn

    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "8000"))
    uvicorn.run(
        "agentguard.api:get_default_app",
        factory=True,
        host=host,
        port=port,
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
    return 0
