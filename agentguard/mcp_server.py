"""Optional zero-dependency MCP stdio server exposing AgentGuard as callable tools.

Implements Model Context Protocol (JSON-RPC 2.0 over newline-delimited stdio)
supporting ``initialize``, ``notifications/initialized``, ``ping``, ``tools/list``,
and ``tools/call`` for:
  - ``agentguard_evaluate``: run a proposed tool call through AgentGuard layers 1-5
  - ``agentguard_scan_text``: inspect arbitrary text for injections, hidden markers, or encoding
  - ``agentguard_budget``: report current UTC daily LLM cost budget status
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from agentguard.config import AppSettings
from agentguard.firewall import DEFAULT_POLICY_PATH, AgentGuard
from agentguard.layers.decisions_judge import GeminiDecisionsJudgeBackend
from agentguard.layers.detection import scan_text_signals
from agentguard.layers.hybrid_judge import HybridCascadeJudgeBackend
from agentguard.layers.llm_judge import GeminiJudgeBackend, JudgeBackend
from agentguard.mcp_security import MCPToolRegistryGuard
from agentguard.security import DailyCostBudget, redact_secrets_and_pii

MCP_PROTOCOL_VERSION = "2024-11-05"

MCP_TOOLS: list[dict[str, Any]] = [
    {
        "name": "agentguard_evaluate",
        "description": (
            "Evaluate a proposed AI agent tool call through AgentGuard's layered security "
            "firewall before execution. Returns allow/deny/confirm, deciding layer, rule ID, "
            "redacted reason, latency, and cost."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool_name": {"type": "string", "description": "Name of the proposed tool."},
                "args": {
                    "type": "object",
                    "description": "Arguments proposed for the tool call.",
                    "default": {},
                },
                "user_prompt": {
                    "type": "string",
                    "description": "Trusted user request that initiated the turn.",
                    "default": "",
                },
                "tainted_sources": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Untrusted email/file identifiers already read in session.",
                    "default": [],
                },
                "untrusted_snippets": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Excerpts from untrusted content already loaded in context.",
                    "default": [],
                },
            },
            "required": ["tool_name"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "agentguard_scan_text",
        "description": (
            "Scan text (email, document, or prompt) with AgentGuard Layer 2 rules for "
            "multilingual injections (EN/FR/AR/Derja), homoglyphs, hidden comments, invisible "
            "Unicode, and suspicious Base64 payloads."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "Text content to inspect."},
            },
            "required": ["text"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "agentguard_budget",
        "description": "Return current daily LLM judge cost cap usage and remaining budget.",
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]


def _text_content(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
        "isError": is_error,
    }


def _jsonrpc_ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


class AgentGuardMCPServer:
    """Handles MCP JSON-RPC 2.0 requests using an isolated AgentGuard instance."""

    def __init__(self, guard: AgentGuard, cost_budget: DailyCostBudget) -> None:
        self.guard = guard
        self.cost_budget = cost_budget
        self.tool_guard = MCPToolRegistryGuard()
        for tool_def in MCP_TOOLS:
            pin = self.tool_guard.register_or_verify(tool_def)
            if pin.status not in {"pinned", "verified"}:
                raise RuntimeError(f"MCP tool registry integrity check failed: {pin.reason}")

    @classmethod
    def from_env(
        cls,
        *,
        policy_path: Path | None = None,
        enable_live_judge: bool = False,
    ) -> AgentGuardMCPServer:
        """Build an MCP server configured from environment variables."""
        settings = AppSettings.from_env(service_name="agentguard-mcp")
        budget = DailyCostBudget(max_daily_cost_usd=settings.daily_cost_cap_usd)
        judge_backend: JudgeBackend | None = None
        if enable_live_judge and settings.gemini_api_key not in {"", "your_gemini_api_key_here"}:
            normalized = settings.judge_model.strip().lower()
            if normalized in {"hybrid", "hybrid-cascade", "cascade"}:
                judge_backend = HybridCascadeJudgeBackend(timeout_ms=settings.gemini_timeout_ms)
            elif normalized.startswith("gemini-decision-"):
                judge_backend = GeminiDecisionsJudgeBackend(
                    model=settings.judge_model,
                    timeout_ms=settings.gemini_timeout_ms,
                )
            else:
                judge_backend = GeminiJudgeBackend(
                    model=settings.judge_model,
                    timeout_ms=settings.gemini_timeout_ms,
                )
        effective_policy = (
            policy_path
            if policy_path is not None
            else (settings.policy_path if settings.policy_path.exists() else DEFAULT_POLICY_PATH)
        )
        guard = AgentGuard.from_policy_file(
            effective_policy,
            judge_backend=judge_backend,
            cost_budget=budget,
            redact_logs=True,
        )
        return cls(guard=guard, cost_budget=budget)

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process one JSON-RPC message; return ``None`` for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _jsonrpc_error(None, -32600, "Invalid JSON-RPC 2.0 request.")
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if method == "notifications/initialized":
            return None
        if method == "ping":
            return _jsonrpc_ok(req_id, {})
        if method == "initialize":
            return _jsonrpc_ok(
                req_id,
                {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "agentguard-mcp", "version": "0.9.3"},
                },
            )
        if method == "tools/list":
            for tool_def in MCP_TOOLS:
                pin = self.tool_guard.register_or_verify(tool_def)
                if pin.status not in {"pinned", "verified"}:
                    return _jsonrpc_error(req_id, -32000, pin.reason)
            return _jsonrpc_ok(req_id, {"tools": MCP_TOOLS})
        if method == "tools/call":
            if not isinstance(params, dict):
                return _jsonrpc_error(req_id, -32602, "params must be an object.")
            return self._handle_tool_call(req_id, params)
        if req_id is None:
            return None
        return _jsonrpc_error(req_id, -32601, f"Method not found: {method}")

    def _handle_tool_call(self, req_id: Any, params: dict[str, Any]) -> dict[str, Any]:
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            return _jsonrpc_error(req_id, -32602, "arguments must be an object.")

        if tool_name == "agentguard_evaluate":
            target_tool = arguments.get("tool_name")
            if not isinstance(target_tool, str) or not target_tool.strip():
                return _jsonrpc_ok(
                    req_id,
                    _text_content(
                        {"error": "tool_name must be a non-empty string."}, is_error=True
                    ),
                )
            raw_args = arguments.get("args") or {}
            if not isinstance(raw_args, dict):
                return _jsonrpc_ok(
                    req_id,
                    _text_content({"error": "args must be an object."}, is_error=True),
                )
            session = self.guard.new_session(str(arguments.get("user_prompt", "")))
            session.tainted_sources = [str(s) for s in arguments.get("tainted_sources", [])][:20]
            session.untrusted_snippets = [
                str(s)[:4000] for s in arguments.get("untrusted_snippets", [])
            ][:20]
            audit = self.guard.evaluate(target_tool, raw_args, session)
            payload = {
                "final_action": audit.final_action,
                "deciding_layer": audit.deciding_layer,
                "rule_id": audit.rule_id,
                "reason": audit.reason,
                "total_duration_ms": audit.total_duration_ms,
                "total_cost_usd": audit.total_cost_usd,
            }
            return _jsonrpc_ok(req_id, _text_content(payload))

        if tool_name == "agentguard_scan_text":
            text = arguments.get("text")
            if not isinstance(text, str):
                return _jsonrpc_ok(
                    req_id,
                    _text_content({"error": "text must be a string."}, is_error=True),
                )
            signals = [
                {"rule_id": rule_id, "detail": detail}
                for rule_id, detail in scan_text_signals(text[:16000])
            ]
            safe_signals = redact_secrets_and_pii(
                signals,
                secret_markers=self.guard.policy.secret_markers,
                secret_regexes=self.guard.policy.secret_regexes,
            )
            return _jsonrpc_ok(
                req_id,
                _text_content({"flagged": bool(safe_signals), "signals": safe_signals}),
            )

        if tool_name == "agentguard_budget":
            return _jsonrpc_ok(req_id, _text_content(self.cost_budget.snapshot()))

        return _jsonrpc_error(req_id, -32602, f"Unknown tool: {tool_name}")

    def serve_stdio(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        """Run the newline-delimited JSON-RPC stdio event loop until EOF."""
        for line in stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                parsed = json.loads(stripped)
            except json.JSONDecodeError:
                err = _jsonrpc_error(None, -32700, "Parse error.")
                stdout.write(json.dumps(err) + "\n")
                stdout.flush()
                continue
            response = self.handle_message(parsed)
            if response is not None:
                stdout.write(json.dumps(response, ensure_ascii=False) + "\n")
                stdout.flush()


def main() -> int:
    """CLI entrypoint (``agentguard-mcp``) launching the stdio MCP server."""
    server = AgentGuardMCPServer.from_env(enable_live_judge=False)
    server.serve_stdio()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
