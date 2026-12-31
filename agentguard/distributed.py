"""Distributed multi-host backends: Redis (rate limit & budget) and Postgres (audit logs)."""

from __future__ import annotations

import json
import threading
import time
import uuid
from datetime import UTC, datetime
from typing import Any

from agentguard.security import redact_secrets_and_pii

# Atomic sliding-window per-client RPM limiter in Redis (sorted set of timestamps in ms).
_RATE_LIMIT_LUA = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms - window_ms)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local oldest_ms = tonumber(oldest[2]) or now_ms
    local retry_ms = math.max(10, window_ms - (now_ms - oldest_ms))
    return {0, retry_ms}
end
redis.call('ZADD', key, now_ms, member)
redis.call('PEXPIRE', key, window_ms + 5000)
return {1, 0}
"""

# Atomic daily UTC USD budget increment with 48-hour expiry.
_BUDGET_INCR_LUA = """
local key = KEYS[1]
local inc = tonumber(ARGV[1])
local ttl_s = tonumber(ARGV[2])
local total = redis.call('INCRBYFLOAT', key, inc)
redis.call('EXPIRE', key, ttl_s)
return total
"""


class RedisRateLimiter:
    """Multi-host sliding-window RPM limiter backed by Redis atomic Lua scripts."""

    def __init__(
        self,
        redis_url: str,
        rpm: int,
        *,
        window_seconds: float = 60.0,
        key_prefix: str = "agentguard:rl",
        client: Any | None = None,
    ) -> None:
        if rpm <= 0:
            raise ValueError("rpm must be positive.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        self.redis_url = redis_url
        self.rpm = rpm
        self.window_seconds = window_seconds
        self.key_prefix = key_prefix
        if client is not None:
            self._client = client
        else:
            try:
                import redis  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "Redis backend requires optional dependency: "
                    "pip install 'agentguard-fw[distributed]'"
                ) from exc
            self._client = redis.Redis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=3.0,
                socket_timeout=3.0,
            )

    def allow(self, client_id: str, *, now: float | None = None) -> tuple[bool, float]:
        """Return ``(allowed, retry_after_seconds)`` atomically across all replicas."""
        now_ms = int((time.time() if now is None else now) * 1000)
        window_ms = int(self.window_seconds * 1000)
        clean_id = client_id.strip() or "anonymous"
        key = f"{self.key_prefix}:{clean_id}"
        member = f"{now_ms}:{uuid.uuid4().hex[:10]}"
        result = self._client.eval(_RATE_LIMIT_LUA, 1, key, now_ms, window_ms, self.rpm, member)
        allowed = int(result[0]) == 1
        retry_after_s = 0.0 if allowed else round(float(result[1]) / 1000.0, 2)
        return allowed, retry_after_s

    def ping(self) -> bool:
        """Return True if Redis responds to PING."""
        return bool(self._client.ping())

    def close(self) -> None:
        """Close the underlying Redis client pool if supported."""
        closer = getattr(self._client, "close", None)
        if callable(closer):
            closer()


class RedisDailyCostBudget:
    """Multi-host UTC daily LLM spend budget backed by Redis atomic Lua scripts."""

    def __init__(
        self,
        redis_url: str,
        max_daily_cost_usd: float,
        *,
        key_prefix: str = "agentguard:budget",
        ttl_seconds: int = 172_800,
        client: Any | None = None,
    ) -> None:
        if max_daily_cost_usd < 0:
            raise ValueError("max_daily_cost_usd cannot be negative.")
        self.redis_url = redis_url
        self.max_daily_cost_usd = max_daily_cost_usd
        self.key_prefix = key_prefix
        self.ttl_seconds = ttl_seconds
        if client is not None:
            self._client = client
        else:
            try:
                import redis  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "Redis backend requires optional dependency: "
                    "pip install 'agentguard-fw[distributed]'"
                ) from exc
            self._client = redis.Redis.from_url(
                redis_url,
                decode_responses=True,
                socket_connect_timeout=3.0,
                socket_timeout=3.0,
            )

    @staticmethod
    def _today_utc() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d")

    def _day_key(self) -> tuple[str, str]:
        today = self._today_utc()
        return today, f"{self.key_prefix}:{today}"

    def _read_spent(self, key: str) -> float:
        raw = self._client.get(key)
        return max(0.0, float(raw)) if raw is not None else 0.0

    def can_spend(self, estimated_next_usd: float = 0.0) -> bool:
        """Check whether spending ``estimated_next_usd`` stays within global daily cap."""
        _, key = self._day_key()
        spent = self._read_spent(key)
        return (spent + max(0.0, estimated_next_usd)) <= self.max_daily_cost_usd

    def record(self, amount_usd: float) -> float:
        """Atomically add actual incurred cost to today's shared global counter."""
        _, key = self._day_key()
        inc = max(0.0, amount_usd)
        updated = float(self._client.eval(_BUDGET_INCR_LUA, 1, key, inc, self.ttl_seconds))
        return round(updated, 8)

    def snapshot(self) -> dict[str, Any]:
        """Return current UTC day global spend and remaining budget."""
        today, key = self._day_key()
        spent = self._read_spent(key)
        remaining = max(0.0, self.max_daily_cost_usd - spent)
        return {
            "date_utc": today,
            "spent_usd": round(spent, 8),
            "remaining_usd": round(remaining, 8),
            "max_daily_cost_usd": self.max_daily_cost_usd,
        }

    def close(self) -> None:
        """Close the underlying Redis client pool if supported."""
        closer = getattr(self._client, "close", None)
        if callable(closer):
            closer()


class PostgresLogStore:
    """Thread-safe PostgreSQL store persisting redacted AgentGuard audit entries."""

    def __init__(self, dsn: str, *, conn: Any | None = None) -> None:
        self.dsn = dsn
        self._lock = threading.Lock()
        if conn is not None:
            self._conn = conn
        else:
            try:
                import psycopg  # type: ignore[import-not-found]
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL backend requires optional dependency: "
                    "pip install 'agentguard-fw[distributed]'"
                ) from exc
            self._conn = psycopg.connect(dsn, autocommit=True, connect_timeout=5)
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_events (
                    id BIGSERIAL PRIMARY KEY,
                    timestamp_utc TEXT NOT NULL,
                    tool_name TEXT NOT NULL,
                    final_action TEXT NOT NULL,
                    deciding_layer TEXT NOT NULL,
                    rule_id TEXT,
                    reason TEXT NOT NULL,
                    total_duration_ms DOUBLE PRECISION NOT NULL,
                    total_cost_usd DOUBLE PRECISION NOT NULL,
                    trace_id TEXT,
                    span_id TEXT,
                    payload_json JSONB NOT NULL
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp_utc DESC)"
            )

    def insert(self, entry: dict[str, Any]) -> int:
        """Persist one redacted audit entry and return its assigned primary key."""
        safe = redact_secrets_and_pii(entry)
        ts = str(safe.get("timestamp_utc") or datetime.now(UTC).isoformat())
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_events (
                    timestamp_utc, tool_name, final_action, deciding_layer,
                    rule_id, reason, total_duration_ms, total_cost_usd,
                    trace_id, span_id, payload_json
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                RETURNING id
                """,
                (
                    ts,
                    str(safe.get("tool_name", "")),
                    str(safe.get("final_action", "")),
                    str(safe.get("deciding_layer", "")),
                    safe.get("rule_id"),
                    str(safe.get("reason", "")),
                    float(safe.get("total_duration_ms") or 0.0),
                    float(safe.get("total_cost_usd") or 0.0),
                    safe.get("trace_id"),
                    safe.get("span_id"),
                    json.dumps(safe, ensure_ascii=False),
                ),
            )
            row = cur.fetchone()
            return int(row[0]) if row else 0

    def recent(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return newest audit entries up to ``limit``."""
        bounded = max(1, min(limit, 1000))
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                "SELECT payload_json FROM audit_events ORDER BY id DESC LIMIT %s",
                (bounded,),
            )
            rows = cur.fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            val = r[0]
            out.append(val if isinstance(val, dict) else json.loads(val))
        return out

    def summary(self) -> dict[str, Any]:
        """Return aggregate counts and total cost stored in PostgreSQL."""
        with self._lock, self._conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN final_action = 'deny' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(total_cost_usd), 0.0)
                FROM audit_events
                """
            )
            total, denied, cost = cur.fetchone()
        return {
            "total_events": int(total or 0),
            "blocked_events": int(denied or 0),
            "total_cost_usd": round(float(cost or 0.0), 8),
        }

    def close(self) -> None:
        """Close the PostgreSQL connection cleanly."""
        with self._lock:
            self._conn.close()
