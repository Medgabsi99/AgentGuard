"""Structured JSON logging, runtime metrics collection, and threshold alerting."""

from __future__ import annotations

import json
import logging
import sys
import threading
from collections import deque
from datetime import UTC, datetime
from typing import Any

from agentguard.security import redact_text


class JsonLogFormatter(logging.Formatter):
    """Render Python log records as single-line secret-redacted JSON."""

    def __init__(self, service_name: str = "agentguard") -> None:
        super().__init__()
        self.service_name = service_name

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "service": self.service_name,
            "logger": record.name,
            "message": redact_text(record.getMessage()),
        }
        if record.exc_info:
            payload["exception_type"] = record.exc_info[0].__name__ if record.exc_info[0] else ""
        return json.dumps(payload, ensure_ascii=False)


def configure_json_logging(service_name: str = "agentguard", level: str = "INFO") -> None:
    """Configure root logger once to emit redacted structured JSON to stdout."""
    root = logging.getLogger()
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter(service_name=service_name))
    root.handlers = [handler]


def _percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 4)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = int(rank)
    high = min(len(ordered) - 1, low + 1)
    frac = rank - low
    return round(ordered[low] + (ordered[high] - ordered[low]) * frac, 4)


class MetricsRegistry:
    """Thread-safe in-memory counters, rolling latency window, and threshold alert evaluator."""

    def __init__(
        self,
        *,
        error_rate_threshold: float = 0.10,
        cost_ratio_threshold: float = 0.80,
        latency_window: int = 1000,
    ) -> None:
        self.error_rate_threshold = error_rate_threshold
        self.cost_ratio_threshold = cost_ratio_threshold
        self._lock = threading.Lock()
        self._started_at_utc = datetime.now(UTC).isoformat()
        self._total_requests = 0
        self._allowed = 0
        self._blocked = 0
        self._confirm = 0
        self._errors = 0
        self._rate_limited = 0
        self._unauthorized = 0
        self._total_cost_usd = 0.0
        self._latencies_ms: deque[float] = deque(maxlen=latency_window)
        self._alerts: deque[dict[str, Any]] = deque(maxlen=50)
        self._logger = logging.getLogger("agentguard.metrics")

    def record_decision(
        self,
        *,
        action: str,
        duration_ms: float,
        cost_usd: float,
        daily_spent_usd: float = 0.0,
        daily_cap_usd: float = 0.0,
    ) -> None:
        """Record one firewall evaluation outcome and evaluate cost/error alerts."""
        with self._lock:
            self._total_requests += 1
            if action == "allow":
                self._allowed += 1
            elif action == "deny":
                self._blocked += 1
            elif action == "confirm":
                self._confirm += 1
            self._total_cost_usd = round(self._total_cost_usd + max(0.0, cost_usd), 8)
            self._latencies_ms.append(max(0.0, duration_ms))
            self._check_alerts_locked(daily_spent_usd=daily_spent_usd, daily_cap_usd=daily_cap_usd)

    def record_http_error(self, status_code: int) -> None:
        """Track server errors, rate limits, and unauthorized probes."""
        with self._lock:
            if status_code >= 500:
                self._errors += 1
            elif status_code == 429:
                self._rate_limited += 1
            elif status_code == 401:
                self._unauthorized += 1
            self._check_alerts_locked(daily_spent_usd=0.0, daily_cap_usd=0.0)

    def _emit_alert_locked(self, alert_type: str, message: str) -> None:
        alert = {
            "timestamp_utc": datetime.now(UTC).isoformat(),
            "type": alert_type,
            "message": message,
        }
        # Avoid spamming duplicate identical alert types on every consecutive request.
        if self._alerts and self._alerts[-1]["type"] == alert_type:
            self._alerts[-1] = alert
        else:
            self._alerts.append(alert)
        self._logger.warning("ALERT [%s]: %s", alert_type, message)

    def _check_alerts_locked(self, *, daily_spent_usd: float, daily_cap_usd: float) -> None:
        denom = max(1, self._total_requests + self._errors)
        error_rate = self._errors / denom
        if self._errors >= 1 and error_rate >= self.error_rate_threshold:
            self._emit_alert_locked(
                "HIGH_ERROR_RATE",
                f"Error rate {error_rate * 100:.1f}% >= threshold "
                f"{self.error_rate_threshold * 100:.1f}% ({self._errors}/{denom}).",
            )
        if daily_cap_usd > 0 and (daily_spent_usd / daily_cap_usd) >= self.cost_ratio_threshold:
            ratio = daily_spent_usd / daily_cap_usd
            self._emit_alert_locked(
                "HIGH_DAILY_COST",
                f"Daily LLM spend ${daily_spent_usd:.4f} reached {ratio * 100:.1f}% "
                f"of cap ${daily_cap_usd:.4f}.",
            )

    def snapshot(
        self, *, daily_spent_usd: float = 0.0, daily_cap_usd: float = 0.0
    ) -> dict[str, Any]:
        """Return JSON-serializable operational metrics and active threshold alerts."""
        with self._lock:
            latencies = list(self._latencies_ms)
            denom = max(1, self._total_requests + self._errors)
            error_rate = self._errors / denom
            active_alerts = list(self._alerts)
            return {
                "started_at_utc": self._started_at_utc,
                "requests_total": self._total_requests,
                "decisions": {
                    "allow": self._allowed,
                    "deny": self._blocked,
                    "confirm": self._confirm,
                },
                "http_errors_5xx": self._errors,
                "rate_limited_429": self._rate_limited,
                "unauthorized_401": self._unauthorized,
                "error_rate": round(error_rate, 4),
                "latency_ms": {
                    "median": _percentile(latencies, 50.0),
                    "p95": _percentile(latencies, 95.0),
                },
                "cost_usd": {
                    "total_process": round(self._total_cost_usd, 8),
                    "daily_spent": round(daily_spent_usd, 8),
                    "daily_cap": round(daily_cap_usd, 8),
                },
                "alerts_active": active_alerts,
                "thresholds": {
                    "error_rate": self.error_rate_threshold,
                    "cost_ratio": self.cost_ratio_threshold,
                },
            }

    def to_prometheus(self, *, daily_spent_usd: float = 0.0, daily_cap_usd: float = 0.0) -> str:
        """Render current operational metrics in Prometheus 0.0.4 text exposition format."""
        snap = self.snapshot(daily_spent_usd=daily_spent_usd, daily_cap_usd=daily_cap_usd)
        active_types = {str(a.get("type", "")) for a in snap["alerts_active"]}
        decisions = snap["decisions"]
        latency = snap["latency_ms"]
        cost = snap["cost_usd"]
        lines = [
            "# HELP agentguard_requests_total Total tool-call evaluations processed.",
            "# TYPE agentguard_requests_total counter",
            f"agentguard_requests_total {snap['requests_total']}",
            "# HELP agentguard_decisions_total Firewall decisions grouped by final action.",
            "# TYPE agentguard_decisions_total counter",
            f'agentguard_decisions_total{{action="allow"}} {decisions["allow"]}',
            f'agentguard_decisions_total{{action="deny"}} {decisions["deny"]}',
            f'agentguard_decisions_total{{action="confirm"}} {decisions["confirm"]}',
            "# HELP agentguard_http_errors_total Security and server HTTP error counters.",
            "# TYPE agentguard_http_errors_total counter",
            f'agentguard_http_errors_total{{code="401"}} {snap["unauthorized_401"]}',
            f'agentguard_http_errors_total{{code="429"}} {snap["rate_limited_429"]}',
            f'agentguard_http_errors_total{{code="5xx"}} {snap["http_errors_5xx"]}',
            "# HELP agentguard_error_rate Current HTTP 5xx error ratio.",
            "# TYPE agentguard_error_rate gauge",
            f"agentguard_error_rate {snap['error_rate']}",
            "# HELP agentguard_decision_duration_ms Rolling evaluation latency quantiles (ms).",
            "# TYPE agentguard_decision_duration_ms gauge",
            f'agentguard_decision_duration_ms{{quantile="0.5"}} {latency["median"]}',
            f'agentguard_decision_duration_ms{{quantile="0.95"}} {latency["p95"]}',
            "# HELP agentguard_cost_usd_total Cumulative equivalent LLM cost for this process.",
            "# TYPE agentguard_cost_usd_total counter",
            f"agentguard_cost_usd_total {cost['total_process']}",
            "# HELP agentguard_daily_cost_spent_usd Current UTC day shared LLM spend (USD).",
            "# TYPE agentguard_daily_cost_spent_usd gauge",
            f"agentguard_daily_cost_spent_usd {cost['daily_spent']}",
            "# HELP agentguard_daily_cost_cap_usd Configured UTC daily LLM spend cap (USD).",
            "# TYPE agentguard_daily_cost_cap_usd gauge",
            f"agentguard_daily_cost_cap_usd {cost['daily_cap']}",
            "# HELP agentguard_alert_active Whether a threshold alert is currently active (0/1).",
            "# TYPE agentguard_alert_active gauge",
            f'agentguard_alert_active{{type="HIGH_ERROR_RATE"}} '
            f"{1 if 'HIGH_ERROR_RATE' in active_types else 0}",
            f'agentguard_alert_active{{type="HIGH_DAILY_COST"}} '
            f"{1 if 'HIGH_DAILY_COST' in active_types else 0}",
            "",
        ]
        return "\n".join(lines)
