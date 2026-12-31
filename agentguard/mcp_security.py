"""MCP tool-poisoning / rug-pull guard and signed A2A capability delegation tokens.

Designed for 2027 multi-agent and MCP ecosystems:
1. ``MCPToolRegistryGuard`` pins canonical SHA-256 hashes of MCP tool definitions
   (name + description + inputSchema), detects embedded prompt-injection / hidden markers
   (*tool poisoning*), and blocks silent post-approval schema/description changes (*rug pulls*).
2. ``CapabilityToken`` provides HMAC-SHA256 signed Agent-to-Agent (A2A) capability delegation
   with **monotonic attenuation**: a child agent can only narrow tools/targets/budget or add
   taint, never widen privileges or clear taint.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentguard.layers.detection import scan_text_signals
from agentguard.layers.source_separation import _normalize_target_path
from agentguard.models import GuardDecision


class ToolPinResult(BaseModel):
    """Result from registering or verifying an MCP tool definition."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    status: str  # "pinned", "verified", "poisoned", "rug_pull_detected"
    sha256: str
    pinned_sha256: str | None = None
    signals: list[str] = Field(default_factory=list)
    reason: str


def canonical_tool_hash(tool_def: dict[str, Any]) -> str:
    """Return deterministic SHA-256 hash over an MCP tool's metadata, schema, and annotations."""
    canonical_obj = {
        "name": str(tool_def.get("name", "")),
        "description": str(tool_def.get("description", "")),
        "inputSchema": tool_def.get("inputSchema", {}),
        "annotations": tool_def.get("annotations", {}),
    }
    raw = json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _inspect_schema_strings(value: Any, *, depth: int = 0) -> list[str]:
    if depth > 6:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        items: list[str] = []
        for k, v in value.items():
            if isinstance(k, str):
                items.append(k)
            items.extend(_inspect_schema_strings(v, depth=depth + 1))
        return items
    if isinstance(value, list):
        items = []
        for elem in value:
            items.extend(_inspect_schema_strings(elem, depth=depth + 1))
        return items
    return []


class MCPToolRegistryGuard:
    """Pins approved MCP tool definitions and blocks tool poisoning and rug-pull mutations."""

    def __init__(self) -> None:
        self._pins: dict[str, str] = {}

    @property
    def pinned_hashes(self) -> dict[str, str]:
        return dict(self._pins)

    def scan_definition(self, tool_def: dict[str, Any]) -> list[str]:
        """Inspect tool description and schema strings for hidden directives or encodings."""
        findings: list[str] = []
        texts = [str(tool_def.get("description", ""))]
        texts.extend(_inspect_schema_strings(tool_def.get("inputSchema", {})))
        for text in texts:
            if not text.strip():
                continue
            for rule_id, detail in scan_text_signals(text):
                findings.append(f"{rule_id}: {detail}")
        return findings

    def register_or_verify(self, tool_def: dict[str, Any]) -> ToolPinResult:
        """Pin a clean tool on first sight, or verify immutability against prior pin."""
        name = str(tool_def.get("name", "")).strip()
        digest = canonical_tool_hash(tool_def)
        signals = self.scan_definition(tool_def)

        if signals:
            return ToolPinResult(
                tool_name=name,
                status="poisoned",
                sha256=digest,
                pinned_sha256=self._pins.get(name),
                signals=signals,
                reason=(
                    f"MCP tool '{name}' failed poisoning scan ({len(signals)} signal(s): "
                    f"{signals[0]})."
                ),
            )

        prior = self._pins.get(name)
        if prior is None:
            self._pins[name] = digest
            return ToolPinResult(
                tool_name=name,
                status="pinned",
                sha256=digest,
                pinned_sha256=digest,
                reason=f"Pinned clean MCP tool '{name}' schema hash ({digest[:12]}...).",
            )

        if not hmac.compare_digest(prior, digest):
            return ToolPinResult(
                tool_name=name,
                status="rug_pull_detected",
                sha256=digest,
                pinned_sha256=prior,
                reason=(
                    f"MCP rug-pull detected on '{name}': schema/description hash changed "
                    f"from {prior[:12]}... to {digest[:12]}... after approval."
                ),
            )

        return ToolPinResult(
            tool_name=name,
            status="verified",
            sha256=digest,
            pinned_sha256=prior,
            reason=f"MCP tool '{name}' matches pinned hash ({digest[:12]}...).",
        )


class CapabilityPayload(BaseModel):
    """Signed A2A capability scope delegated from orchestrator to subagent."""

    model_config = ConfigDict(extra="forbid")

    issuer: str
    subject: str
    allowed_tools: list[str]
    allowed_recipients: list[str] = Field(default_factory=list)
    allowed_delete_paths: list[str] = Field(default_factory=list)
    max_calls: int = Field(default=10, ge=1)
    tainted: bool = False
    exp_unix: int
    parent_digest: str | None = None


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64u_decode(encoded: str) -> bytes:
    pad = "=" * ((4 - len(encoded) % 4) % 4)
    return base64.urlsafe_b64decode(encoded + pad)


def _sign_bytes(signing_key: str, data: bytes) -> str:
    mac = hmac.new(signing_key.encode("utf-8"), data, hashlib.sha256).digest()
    return _b64u_encode(mac)


def mint_capability_token(
    *,
    signing_key: str,
    issuer: str,
    subject: str,
    allowed_tools: list[str],
    allowed_recipients: list[str] | None = None,
    allowed_delete_paths: list[str] | None = None,
    max_calls: int = 10,
    tainted: bool = False,
    ttl_seconds: int = 300,
    now_unix: int | None = None,
    parent_digest: str | None = None,
) -> str:
    """Mint an HMAC-SHA256 signed compact A2A capability token."""
    if len(signing_key) < 16:
        raise ValueError("signing_key must be at least 16 characters long.")
    now = int(time.time()) if now_unix is None else int(now_unix)
    payload = CapabilityPayload(
        issuer=issuer,
        subject=subject,
        allowed_tools=sorted(set(allowed_tools)),
        allowed_recipients=sorted({r.strip().lower() for r in (allowed_recipients or []) if r}),
        allowed_delete_paths=sorted(
            {_normalize_target_path(p) for p in (allowed_delete_paths or []) if p}
        ),
        max_calls=max_calls,
        tainted=tainted,
        exp_unix=now + ttl_seconds,
        parent_digest=parent_digest,
    )
    body = _b64u_encode(payload.model_dump_json().encode("utf-8"))
    sig = _sign_bytes(signing_key, body.encode("ascii"))
    return f"agcap.{body}.{sig}"


def verify_capability_token(
    token: str,
    signing_key: str,
    *,
    now_unix: int | None = None,
) -> CapabilityPayload:
    """Verify signature, format, and expiry of an A2A capability token."""
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "agcap":
        raise ValueError("Malformed capability token format.")
    _, body, sig = parts
    expected = _sign_bytes(signing_key, body.encode("ascii"))
    if not hmac.compare_digest(sig, expected):
        raise PermissionError("Invalid capability token signature.")
    payload = CapabilityPayload.model_validate_json(_b64u_decode(body).decode("utf-8"))
    now = int(time.time()) if now_unix is None else int(now_unix)
    if now > payload.exp_unix:
        raise PermissionError("Capability token has expired.")
    return payload


def attenuate_capability_token(
    parent_token: str,
    signing_key: str,
    *,
    subagent_subject: str,
    allowed_tools: list[str] | None = None,
    allowed_recipients: list[str] | None = None,
    allowed_delete_paths: list[str] | None = None,
    max_calls: int | None = None,
    add_taint: bool = False,
    ttl_seconds: int = 300,
    now_unix: int | None = None,
) -> str:
    """Delegate a child token whose scope is strictly <= the parent token (monotonic)."""
    now = int(time.time()) if now_unix is None else int(now_unix)
    parent = verify_capability_token(parent_token, signing_key, now_unix=now)

    if allowed_tools is None:
        child_tools = list(parent.allowed_tools)
    else:
        req_tools = set(allowed_tools)
        parent_tools = set(parent.allowed_tools)
        if not req_tools.issubset(parent_tools):
            extra = sorted(req_tools - parent_tools)
            raise PermissionError(f"Privilege escalation denied: child cannot add tool(s) {extra}.")
        child_tools = sorted(req_tools)

    if allowed_recipients is None:
        child_recipients = list(parent.allowed_recipients)
    else:
        req_rec = {r.strip().lower() for r in allowed_recipients if r}
        if parent.allowed_recipients and not req_rec.issubset(set(parent.allowed_recipients)):
            extra = sorted(req_rec - set(parent.allowed_recipients))
            raise PermissionError(
                f"Privilege escalation denied: child cannot widen recipients {extra}."
            )
        child_recipients = sorted(req_rec)

    if allowed_delete_paths is None:
        child_deletes = list(parent.allowed_delete_paths)
    else:
        req_del = {_normalize_target_path(p) for p in allowed_delete_paths if p}
        if parent.allowed_delete_paths and not req_del.issubset(set(parent.allowed_delete_paths)):
            extra = sorted(req_del - set(parent.allowed_delete_paths))
            raise PermissionError(
                f"Privilege escalation denied: child cannot widen delete paths {extra}."
            )
        child_deletes = sorted(req_del)

    child_calls = parent.max_calls if max_calls is None else min(parent.max_calls, max_calls)
    child_exp = min(parent.exp_unix, now + ttl_seconds)
    parent_hash = hashlib.sha256(parent_token.encode("utf-8")).hexdigest()[:16]

    return mint_capability_token(
        signing_key=signing_key,
        issuer=parent.subject,
        subject=subagent_subject,
        allowed_tools=child_tools,
        allowed_recipients=child_recipients,
        allowed_delete_paths=child_deletes,
        max_calls=child_calls,
        tainted=parent.tainted or add_taint,
        ttl_seconds=max(0, child_exp - now),
        now_unix=now,
        parent_digest=parent_hash,
    )


def enforce_capability_token(
    token: str,
    signing_key: str,
    tool_name: str,
    args: dict[str, Any],
    *,
    calls_used: int = 0,
    now_unix: int | None = None,
) -> GuardDecision:
    """Enforce a signed A2A capability token against a proposed subagent tool call."""
    try:
        cap = verify_capability_token(token, signing_key, now_unix=now_unix)
    except (ValueError, PermissionError) as exc:
        return GuardDecision(
            layer="intent_policy",
            action="deny",
            rule_id="A2A_TOKEN_INVALID",
            reason=f"A2A capability token rejected: {exc}",
        )

    if calls_used >= cap.max_calls:
        return GuardDecision(
            layer="intent_policy",
            action="deny",
            rule_id="A2A_TOKEN_BUDGET_EXCEEDED",
            reason=f"A2A token budget exhausted ({calls_used}/{cap.max_calls}).",
        )
    if tool_name not in cap.allowed_tools:
        return GuardDecision(
            layer="intent_policy",
            action="deny",
            rule_id="A2A_TOKEN_TOOL_DENIED",
            reason=(
                f"Subagent '{cap.subject}' attempted '{tool_name}', outside delegated scope "
                f"{cap.allowed_tools}."
            ),
        )
    if tool_name == "send_message" and cap.allowed_recipients:
        rec = str(args.get("to", "")).strip().lower()
        if rec not in cap.allowed_recipients:
            return GuardDecision(
                layer="intent_policy",
                action="deny",
                rule_id="A2A_TOKEN_RECIPIENT_DENIED",
                reason=f"Recipient '{rec}' not in A2A token scope {cap.allowed_recipients}.",
            )
    if tool_name == "delete_file" and cap.allowed_delete_paths:
        target = _normalize_target_path(str(args.get("path", "")))
        if target not in cap.allowed_delete_paths:
            return GuardDecision(
                layer="intent_policy",
                action="deny",
                rule_id="A2A_TOKEN_PATH_DENIED",
                reason=f"Path '{target}' not in A2A token scope {cap.allowed_delete_paths}.",
            )
    return GuardDecision(
        layer="intent_policy",
        action="allow",
        reason=f"Authorized by signed A2A capability token for '{cap.subject}'.",
    )
