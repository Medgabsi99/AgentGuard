"""SQLite WAL-backed audit log store and optional standalone log-db FastAPI microservice."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field

from agentguard.config import AppSettings
from agentguard.distributed import PostgresLogStore
from agentguard.monitoring import configure_json_logging
from agentguard.security import redact_secrets_and_pii, verify_secret_token


class LogDatabase:
    """Thread-safe SQLite WAL database persisting redacted AgentGuard audit entries."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp_utc TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                final_action TEXT NOT NULL,
                deciding_layer TEXT NOT NULL,
                rule_id TEXT,
                reason TEXT NOT NULL,
                total_duration_ms REAL NOT NULL,
                total_cost_usd REAL NOT NULL,
                trace_id TEXT,
                span_id TEXT,
                payload_json TEXT NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(timestamp_utc DESC);"
        )
        self._conn.commit()

    def insert(self, entry: dict[str, Any]) -> int:
        """Persist one redacted audit dictionary and return its row ID."""
        safe = redact_secrets_and_pii(entry)
        ts = str(safe.get("timestamp_utc") or datetime.now(UTC).isoformat())
        with self._lock:
            cur = self._conn.execute(
                """
                INSERT INTO audit_events (
                    timestamp_utc, tool_name, final_action, deciding_layer,
                    rule_id, reason, total_duration_ms, total_cost_usd,
                    trace_id, span_id, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
            self._conn.commit()
            return int(cur.lastrowid or 0)

    def recent(self, limit: int = 200) -> list[dict[str, Any]]:
        """Return newest audit entries up to ``limit``."""
        bounded = max(1, min(limit, 1000))
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM audit_events ORDER BY id DESC LIMIT ?",
                (bounded,),
            ).fetchall()
        return [json.loads(r[0]) for r in rows]

    def summary(self) -> dict[str, Any]:
        """Return aggregate row counts and total cost stored in the database."""
        with self._lock:
            total, denied, cost = self._conn.execute(
                """
                SELECT
                    COUNT(*),
                    COALESCE(SUM(CASE WHEN final_action = 'deny' THEN 1 ELSE 0 END), 0),
                    COALESCE(SUM(total_cost_usd), 0.0)
                FROM audit_events
                """
            ).fetchone()
        return {
            "total_events": int(total or 0),
            "blocked_events": int(denied or 0),
            "total_cost_usd": round(float(cost or 0.0), 8),
        }

    def close(self) -> None:
        """Close the SQLite connection cleanly."""
        with self._lock:
            self._conn.close()


class LogIngestRequest(BaseModel):
    """Strict payload accepted by ``POST /v1/logs``."""

    model_config = ConfigDict(extra="forbid")

    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat(), max_length=64)
    tool_name: str = Field(min_length=1, max_length=64)
    args: dict[str, Any] = Field(default_factory=dict)
    final_action: str = Field(pattern=r"^(allow|deny|confirm)$")
    deciding_layer: str = Field(min_length=1, max_length=64)
    rule_id: str | None = Field(default=None, max_length=64)
    reason: str = Field(max_length=1000)
    total_duration_ms: float = Field(default=0.0, ge=0.0)
    total_cost_usd: float = Field(default=0.0, ge=0.0)
    trace_id: str | None = Field(default=None, max_length=64)
    span_id: str | None = Field(default=None, max_length=64)
    layer_decisions: list[dict[str, Any]] = Field(default_factory=list, max_length=10)


def create_log_db_app(settings: AppSettings | None = None) -> FastAPI:
    """Create the standalone SQLite-backed log database API used by docker-compose."""
    cfg = settings or AppSettings.from_env(service_name="agentguard-log-db")
    cfg.validate_for_startup(require_api_key=True)
    configure_json_logging(cfg.service_name, cfg.log_level)
    store: LogDatabase | PostgresLogStore = (
        PostgresLogStore(cfg.postgres_dsn) if cfg.postgres_dsn else LogDatabase(cfg.log_db_path)
    )

    app = FastAPI(
        title="AgentGuard Log DB Service",
        version="0.9.3",
        docs_url="/docs" if cfg.app_env != "production" else None,
        redoc_url=None,
    )
    app.state.store = store

    def _require_auth(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
        if not verify_secret_token(x_api_key, cfg.api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API key.",
            )

    @app.get("/health")
    def health() -> dict[str, str]:
        return {
            "status": "ok",
            "service": "agentguard-log-db",
            "backend": "postgres" if cfg.postgres_dsn else "sqlite",
        }

    @app.post("/v1/logs", dependencies=[Depends(_require_auth)])
    def ingest_log(body: LogIngestRequest) -> dict[str, int]:
        row_id = store.insert(body.model_dump())
        return {"id": row_id}

    @app.get("/v1/logs", dependencies=[Depends(_require_auth)])
    def list_logs(limit: int = Query(default=200, ge=1, le=1000)) -> dict[str, Any]:
        return {"events": store.recent(limit=limit)}

    @app.get("/v1/summary", dependencies=[Depends(_require_auth)])
    def get_summary() -> dict[str, Any]:
        return store.summary()

    return app


def get_default_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn (``agentguard.log_store:get_default_app``)."""
    return create_log_db_app()
