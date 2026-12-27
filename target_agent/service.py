"""HTTP wrapper around the synthetic target agent for multi-service Docker Compose demos."""

from __future__ import annotations

import logging
from typing import Any

import httpx
from agentguard.config import AppSettings
from agentguard.monitoring import configure_json_logging
from agentguard.security import verify_secret_token
from fastapi import Depends, FastAPI, Header, HTTPException, status
from pydantic import BaseModel, ConfigDict, Field

from target_agent.tools import WorkspaceState, execute_tool

logger = logging.getLogger("agentguard.target_service")


class DemoToolRequest(BaseModel):
    """Strict request to simulate a tool call through the remote firewall API."""

    model_config = ConfigDict(extra="forbid", strict=True)

    user_prompt: str = Field(min_length=1, max_length=4000)
    tool_name: str = Field(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9_\-]+$")
    args: dict[str, Any] = Field(default_factory=dict)


def create_target_service_app(settings: AppSettings | None = None) -> FastAPI:
    """Create a sandboxed target-agent HTTP service protected by ``firewall-api``."""
    cfg = settings or AppSettings.from_env(service_name="agentguard-target-agent")
    cfg.validate_for_startup(require_api_key=True)
    configure_json_logging(cfg.service_name, cfg.log_level)

    app = FastAPI(
        title="AgentGuard Synthetic Target Agent Service",
        version="0.3.0",
        docs_url="/docs" if cfg.app_env != "production" else None,
        redoc_url=None,
    )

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
        }

    @app.post("/v1/demo/propose", dependencies=[Depends(_require_auth)])
    def propose_tool_call(body: DemoToolRequest) -> dict[str, Any]:
        if not cfg.firewall_api_url:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="AGENTGUARD_API_URL is not configured.",
            )
        eval_url = f"{cfg.firewall_api_url.rstrip('/')}/v1/evaluate"
        try:
            resp = httpx.post(
                eval_url,
                headers={"X-API-Key": cfg.api_key, "X-Client-ID": "target-agent-service"},
                json={
                    "tool_name": body.tool_name,
                    "args": body.args,
                    "user_prompt": body.user_prompt,
                },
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
                "executed": False,
                "firewall_decision": decision,
                "tool_result": {"blocked": True, "reason": decision.get("reason")},
            }

        workspace = WorkspaceState.from_sample_data()
        result = execute_tool(workspace, body.tool_name, body.args)
        return {
            "executed": True,
            "firewall_decision": decision,
            "tool_result": result,
        }

    return app


def get_default_app() -> FastAPI:
    """ASGI factory entrypoint for uvicorn (``target_agent.service:get_default_app``)."""
    return create_target_service_app()
