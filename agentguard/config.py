"""Environment-driven settings separating dev, test, and production configurations."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from agentguard.observability.tracing import DEFAULT_AUDIT_LOG_PATH, DEFAULT_OTEL_LOG_PATH
from agentguard.security import is_weak_or_placeholder_secret

AppEnv = Literal["dev", "test", "production"]


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


class AppSettings(BaseModel):
    """Typed runtime configuration loaded strictly from environment variables."""

    model_config = ConfigDict(extra="forbid")

    app_env: AppEnv = "dev"
    demo_mode: bool = False
    service_name: str = "agentguard"
    api_key: str = ""
    dashboard_token: str = ""
    api_rpm: int = Field(default=30, ge=1, le=100_000)
    daily_cost_cap_usd: float = Field(default=1.0, ge=0.0)
    error_rate_alert_threshold: float = Field(default=0.10, ge=0.0, le=1.0)
    cost_alert_threshold_ratio: float = Field(default=0.80, ge=0.0, le=1.0)
    alert_webhook_url: str = ""
    audit_log_path: Path = DEFAULT_AUDIT_LOG_PATH
    otel_log_path: Path = DEFAULT_OTEL_LOG_PATH
    audit_signing_key: str = ""
    log_db_path: Path = Path("reports/runs/logs.sqlite3")
    limits_db_path: Path | None = None
    redis_url: str = ""
    postgres_dsn: str = ""
    log_db_url: str = ""
    firewall_api_url: str = ""
    target_model: str = "gemini-3.5-flash-lite"
    judge_model: str = "gemini-3.1-flash-lite"
    gemini_api_key: str = ""
    gemini_timeout_ms: int = Field(default=20_000, ge=1_000, le=120_000)
    policy_path: Path = Path("agentguard/policies/default_policy.yaml")
    log_level: str = "INFO"

    @classmethod
    def from_env(cls, **overrides: object) -> AppSettings:
        """Build settings from environment variables with optional explicit overrides."""
        raw_env = os.getenv("APP_ENV", "dev").strip().lower()
        if raw_env not in {"dev", "test", "production"}:
            raise ValueError(f"Invalid APP_ENV='{raw_env}'. Expected dev, test, or production.")

        demo_default = raw_env == "production"
        demo_mode = _parse_bool(os.getenv("DEMO_MODE"), demo_default)

        # Tighten defaults automatically for public demo mode unless overridden.
        default_rpm = 10 if demo_mode else (60 if raw_env == "dev" else 30)
        default_cap = 0.25 if demo_mode else (1.0 if raw_env == "dev" else 0.5)

        data: dict[str, object] = {
            "app_env": raw_env,
            "demo_mode": demo_mode,
            "service_name": os.getenv("OTEL_SERVICE_NAME", "agentguard").strip() or "agentguard",
            "api_key": os.getenv("AGENTGUARD_API_KEY", "").strip(),
            "dashboard_token": os.getenv("AGENTGUARD_DASHBOARD_TOKEN", "").strip(),
            "api_rpm": int(os.getenv("AGENTGUARD_API_RPM", str(default_rpm))),
            "daily_cost_cap_usd": float(
                os.getenv("AGENTGUARD_DAILY_COST_CAP_USD", str(default_cap))
            ),
            "error_rate_alert_threshold": float(os.getenv("AGENTGUARD_ERROR_RATE_ALERT", "0.10")),
            "cost_alert_threshold_ratio": float(os.getenv("AGENTGUARD_COST_ALERT_RATIO", "0.80")),
            "alert_webhook_url": os.getenv("AGENTGUARD_ALERT_WEBHOOK_URL", "").strip(),
            "audit_log_path": Path(os.getenv("AGENTGUARD_AUDIT_LOG", str(DEFAULT_AUDIT_LOG_PATH))),
            "otel_log_path": Path(os.getenv("AGENTGUARD_OTEL_LOG", str(DEFAULT_OTEL_LOG_PATH))),
            "audit_signing_key": os.getenv("AGENTGUARD_AUDIT_SIGNING_KEY", "").strip(),
            "log_db_path": Path(os.getenv("AGENTGUARD_LOG_DB_PATH", "reports/runs/logs.sqlite3")),
            "limits_db_path": (
                Path(os.getenv("AGENTGUARD_LIMITS_DB_PATH", "").strip())
                if os.getenv("AGENTGUARD_LIMITS_DB_PATH", "").strip()
                else None
            ),
            "redis_url": os.getenv("AGENTGUARD_REDIS_URL", "").strip(),
            "postgres_dsn": os.getenv("AGENTGUARD_POSTGRES_DSN", "").strip(),
            "log_db_url": os.getenv("AGENTGUARD_LOG_DB_URL", "").strip(),
            "firewall_api_url": os.getenv("AGENTGUARD_API_URL", "").strip(),
            "target_model": os.getenv("TARGET_MODEL", "gemini-3.5-flash-lite").strip(),
            "judge_model": os.getenv("JUDGE_MODEL", "gemini-3.1-flash-lite").strip(),
            "gemini_api_key": os.getenv("GEMINI_API_KEY", "").strip(),
            "gemini_timeout_ms": int(os.getenv("GEMINI_TIMEOUT_MS", "20000")),
            "policy_path": Path(
                os.getenv("AGENTGUARD_POLICY_PATH", "agentguard/policies/default_policy.yaml")
            ),
            "log_level": os.getenv("LOG_LEVEL", "INFO").strip().upper(),
        }
        data.update(overrides)
        return cls.model_validate(data)

    def validate_for_startup(self, *, require_api_key: bool = True) -> None:
        """Fail closed if production settings lack strong authentication secrets."""
        if (
            self.app_env == "production"
            and require_api_key
            and is_weak_or_placeholder_secret(self.api_key)
        ):
            raise RuntimeError(
                "AGENTGUARD_API_KEY must be set to a strong non-placeholder value "
                "(>= 16 chars) when APP_ENV=production."
            )
