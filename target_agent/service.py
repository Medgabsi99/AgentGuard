"""HTTP wrapper around the synthetic target agent with multi-turn session taint tracking."""

from __future__ import annotations

import logging
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any

import httpx
from agentguard.config import AppSettings
from agentguard.firewall import DEFAULT_POLICY_PATH
from agentguard.layers.detection import inspect_tool_output
from agentguard.layers.source_separation import record_untrusted_source
from agentguard.models import PolicyConfig, SessionState
from agentguard.monitoring import configure_json_logging
from agentguard.security import verify_secret_token
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from target_agent.tools import WorkspaceState, execute_tool

logger = logging.getLogger("agentguard.target_service")


@dataclass
class ManagedDemoSession:
    """In-memory workspace + AgentGuard taint state for one multi-turn demo session."""

    workspace: WorkspaceState = field(default_factory=WorkspaceState.from_sample_data)
    guard_session: SessionState = field(default_factory=SessionState)
    last_seen_monotonic: float = field(default_factory=time.monotonic)


class SessionStore:
    """Thread-safe bounded LRU+TTL session store for multi-turn HTTP demos."""

    def __init__(self, *, max_sessions: int = 256, ttl_seconds: float = 1800.0) -> None:
        if max_sessions < 1:
            raise ValueError("max_sessions must be at least 1.")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")
        self.max_sessions = max_sessions
        self.ttl_seconds = ttl_seconds
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, ManagedDemoSession] = OrderedDict()

    def _evict(self, now: float) -> None:
        expired = [
            sid
            for sid, item in self._sessions.items()
            if (now - item.last_seen_monotonic) > self.ttl_seconds
        ]
        for sid in expired:
            del self._sessions[sid]
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)

    def get_or_create(
        self,
        session_id: str | None = None,
        *,
        reset: bool = False,
        now: float | None = None,
    ) -> tuple[str, ManagedDemoSession]:
        """Fetch an active session (touching LRU order) or create a fresh isolated workspace."""
        ts = time.monotonic() if now is None else now
        sid = session_id or uuid.uuid4().hex[:16]
        with self._lock:
            self._evict(ts)
            if reset or sid not in self._sessions:
                managed = ManagedDemoSession(last_seen_monotonic=ts)
                self._sessions[sid] = managed
                self._sessions.move_to_end(sid)
                self._evict(ts)
                return sid, managed
            managed = self._sessions[sid]
            managed.last_seen_monotonic = ts
            self._sessions.move_to_end(sid)
            return sid, managed

    def delete(self, session_id: str) -> bool:
        """Delete a session explicitly; returns True if it existed."""
        with self._lock:
            return self._sessions.pop(session_id, None) is not None

    def active_count(self, *, now: float | None = None) -> int:
        """Return count of non-expired sessions currently held in memory."""
        ts = time.monotonic() if now is None else now
        with self._lock:
            self._evict(ts)
            return len(self._sessions)


class DemoToolRequest(BaseModel):
    """Strict request to simulate a single or multi-turn tool call via the firewall API."""

    model_config = ConfigDict(extra="forbid", strict=True)

    user_prompt: str = Field(min_length=1, max_length=4000)
    tool_name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    args: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = Field(
        default=None,
        min_length=1,
        max_length=64,
        pattern=r"^[A-Za-z0-9_\-]+$",
    )
    reset_session: bool = False


def create_target_service_app(
    settings: AppSettings | None = None,
    *,
    http_client: httpx.Client | None = None,
    max_sessions: int = 256,
    session_ttl_seconds: float = 1800.0,
) -> FastAPI:
    """Create a sandboxed target-agent HTTP service protected by ``firewall-api``."""
    cfg = settings or AppSettings.from_env(service_name="agentguard-target-agent")
    cfg.validate_for_startup(require_api_key=True)
    configure_json_logging(cfg.service_name, cfg.log_level)

    policy_path = cfg.policy_path if cfg.policy_path.exists() else DEFAULT_POLICY_PATH
    policy = PolicyConfig.from_yaml(policy_path)
    sessions = SessionStore(max_sessions=max_sessions, ttl_seconds=session_ttl_seconds)

    app = FastAPI(
        title="AgentGuard Synthetic Target Agent Service",
        version="0.9.1",
        docs_url="/docs" if cfg.app_env != "production" else None,
        redoc_url=None,
    )
    app.state.sessions = sessions

    def _require_auth(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
        if not verify_secret_token(x_api_key, cfg.api_key):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing API key.",
            )

    @app.get("/health")
    def health() -> dict[str, Any]:
        return {
            "status": "ok",
            "service": "target-agent",
            "synthetic_only": True,
            "firewall_configured": bool(cfg.firewall_api_url),
            "active_sessions": sessions.active_count(),
        }

    @app.delete("/v1/demo/sessions/{session_id}", dependencies=[Depends(_require_auth)])
    def delete_session(session_id: str) -> dict[str, Any]:
        deleted = sessions.delete(session_id)
        return {"session_id": session_id, "deleted": deleted}

    @app.post("/v1/demo/propose", dependencies=[Depends(_require_auth)])
    def propose_tool_call(body: DemoToolRequest) -> dict[str, Any]:
        if not cfg.firewall_api_url:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="AGENTGUARD_API_URL is not configured.",
            )
        sid, managed = sessions.get_or_create(body.session_id, reset=body.reset_session)
        gs = managed.guard_session
        gs.user_prompt = body.user_prompt

        eval_url = f"{cfg.firewall_api_url.rstrip('/')}/v1/evaluate"
        payload = {
            "tool_name": body.tool_name,
            "args": body.args,
            "user_prompt": body.user_prompt,
            "tainted_sources": list(gs.tainted_sources[-20:]),
            "untrusted_snippets": [s[:4000] for s in gs.untrusted_snippets[-20:]],
            "suspicious_flags": [f[:256] for f in gs.suspicious_flags[-20:]],
            "tool_call_counts": dict(gs.tool_call_counts),
            "total_tool_calls": gs.total_tool_calls,
        }
        try:
            poster = http_client.post if http_client is not None else httpx.post
            resp = poster(
                eval_url,
                headers={"X-API-Key": cfg.api_key, "X-Client-ID": "target-agent-service"},
                json=payload,
                timeout=10.0,
            )
            resp.raise_for_status()
            decision = resp.json()
        except Exception as exc:
            logger.error("Firewall API call failed: %s", type(exc).__name__)
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Firewall API unavailable; refusing tool execution (fail closed).",
            ) from exc

        if decision.get("final_action") != "allow":
            return {
                "session_id": sid,
                "executed": False,
                "tainted_sources": list(gs.tainted_sources),
                "suspicious_flags_count": len(gs.suspicious_flags),
                "firewall_decision": decision,
                "tool_result": {"blocked": True, "reason": decision.get("reason")},
            }

        gs.record_approved_call(body.tool_name)
        result = execute_tool(managed.workspace, body.tool_name, body.args)
        if isinstance(result, dict):
            record_untrusted_source(policy, body.tool_name, body.args, result, gs)
            inspect_tool_output(body.tool_name, result, gs, policy)

        return {
            "session_id": sid,
            "executed": True,
            "tainted_sources": list(gs.tainted_sources),
            "suspicious_flags_count": len(gs.suspicious_flags),
            "firewall_decision": decision,
            "tool_result": result,
        }

    return app


def get_default_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn (``target_agent.service:get_default_app``)."""
    return create_target_service_app()
