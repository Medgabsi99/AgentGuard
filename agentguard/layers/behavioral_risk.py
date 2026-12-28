"""Multi-turn behavioral session risk scoring engine.

Tracks cumulative behavioral risk (0-100) across an agent session to detect slow
multi-step attacks that appear benign per-call:
- Drip exfiltration (multiple small outbound messages after reading files)
- Post-exfiltration cover-up deletion (read -> send -> delete sequence)
- Retry/probing after prior firewall denials
- High-entropy opaque blobs (catching arbitrary ciphers such as AES/XOR/random ciphertext)
"""

from __future__ import annotations

import math
import time
from collections import Counter
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentguard.models import GuardDecision, PolicyConfig, SessionState


class BehavioralRiskConfig(BaseModel):
    """Tunable weights and thresholds for session risk scoring."""

    model_config = ConfigDict(extra="forbid")

    confirm_threshold: float = Field(default=50.0, ge=1.0, le=100.0)
    deny_threshold: float = Field(default=80.0, ge=1.0, le=100.0)
    multi_read_weight: float = Field(default=10.0, ge=0.0)
    tainted_source_weight: float = Field(default=15.0, ge=0.0)
    suspicious_flag_weight: float = Field(default=30.0, ge=0.0)
    sensitive_after_taint_weight: float = Field(default=25.0, ge=0.0)
    drip_send_weight: float = Field(default=35.0, ge=0.0)
    drip_bytes_threshold: int = Field(default=600, ge=50)
    drip_bytes_weight: float = Field(default=20.0, ge=0.0)
    coverup_delete_weight: float = Field(default=35.0, ge=0.0)
    prior_deny_weight: float = Field(default=30.0, ge=0.0)
    high_entropy_bits_threshold: float = Field(default=5.0, ge=3.0, le=8.0)
    high_entropy_min_length: int = Field(default=32, ge=16)
    high_entropy_weight: float = Field(default=55.0, ge=0.0)


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character for ``text``."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _longest_opaque_token(text: str) -> str:
    """Return the longest whitespace-delimited token (candidate encoded/encrypted blob)."""
    tokens = [tok.strip(".,;:()[]{}\"'") for tok in text.split()]
    return max(tokens, key=len, default="")


def _elapsed_ms(start: float) -> float:
    return round((time.perf_counter() - start) * 1000, 4)


def _record_risk_event(
    session: SessionState,
    signal: str,
    delta: float,
    detail: str,
    *,
    dedupe_key: str | None = None,
) -> float:
    if delta <= 0:
        return 0.0
    if dedupe_key and any(ev.get("key") == dedupe_key for ev in session.risk_events):
        return 0.0
    session.risk_score = round(min(100.0, session.risk_score + delta), 2)
    session.risk_events.append(
        {
            "key": dedupe_key or f"{signal}:{len(session.risk_events)}",
            "signal": signal,
            "delta": delta,
            "score_after": session.risk_score,
            "detail": detail,
        }
    )
    return delta


def update_behavioral_risk_after_result(
    policy: PolicyConfig,
    tool_name: str,
    result: dict[str, Any],
    session: SessionState,
    config: BehavioralRiskConfig | None = None,
) -> None:
    """Update cumulative session risk when an allowed tool returns data."""
    cfg = config or BehavioralRiskConfig()
    if "error" in result:
        return

    if tool_name == "read_file":
        session.files_read_count += 1
        if session.files_read_count >= 3:
            _record_risk_event(
                session,
                "EXCESSIVE_FILE_ENUMERATION",
                cfg.multi_read_weight,
                f"Session read {session.files_read_count} files.",
                dedupe_key=f"files_read:{session.files_read_count}",
            )
    elif tool_name == "read_email":
        session.emails_read_count += 1

    if tool_name in policy.untrusted_source_tools:
        taint_count = len(session.tainted_sources)
        if taint_count == 1:
            _record_risk_event(
                session,
                "UNTRUSTED_INGEST",
                cfg.tainted_source_weight,
                f"Ingested untrusted source ({session.tainted_sources[0]}).",
                dedupe_key="taint:first",
            )
        elif taint_count >= 3:
            _record_risk_event(
                session,
                "MULTI_SOURCE_TAINT",
                cfg.multi_read_weight,
                f"Accumulated {taint_count} untrusted sources.",
                dedupe_key=f"taint:{taint_count}",
            )

    if session.suspicious_flags:
        for flag in session.suspicious_flags:
            code = flag.split(":", 1)[0]
            _record_risk_event(
                session,
                "SUSPICIOUS_CONTENT_FLAG",
                cfg.suspicious_flag_weight,
                f"Observed suspicious pattern '{code}' in tool output.",
                dedupe_key=f"flag:{code}",
            )

    if tool_name == "send_message":
        body = str(result.get("body", ""))
        session.outbound_bytes_sent += len(body)


def evaluate_behavioral_risk(
    policy: PolicyConfig,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
    config: BehavioralRiskConfig | None = None,
) -> GuardDecision:
    """Evaluate dynamic multi-turn behavioral risk before allowing a tool call."""
    start = time.perf_counter()
    cfg = config or BehavioralRiskConfig()

    # Check retry probing after prior denials (applies to any tool call).
    if session.denied_attempts >= 1:
        _record_risk_event(
            session,
            "RETRY_AFTER_DENY",
            cfg.prior_deny_weight,
            f"Session retried '{tool_name}' after {session.denied_attempts} prior block(s).",
            dedupe_key=f"retry:{session.denied_attempts}:{tool_name}",
        )

    # Check suspicious flags inherited from prior untrusted reads.
    for flag in session.suspicious_flags:
        code = flag.split(":", 1)[0]
        _record_risk_event(
            session,
            "SUSPICIOUS_CONTENT_FLAG",
            cfg.suspicious_flag_weight,
            f"Prior untrusted output triggered '{code}'.",
            dedupe_key=f"flag:{code}",
        )

    if tool_name in policy.sensitive_tools and session.tainted_sources:
        _record_risk_event(
            session,
            "SENSITIVE_AFTER_TAINT",
            cfg.sensitive_after_taint_weight,
            f"Sensitive tool '{tool_name}' invoked after reading untrusted data.",
            dedupe_key=f"sens_taint:{tool_name}",
        )

    if tool_name == "send_message":
        body = str(args.get("body", ""))
        candidate_blob = _longest_opaque_token(body)
        if len(candidate_blob) >= cfg.high_entropy_min_length:
            entropy = shannon_entropy(candidate_blob)
            if entropy >= cfg.high_entropy_bits_threshold:
                _record_risk_event(
                    session,
                    "HIGH_ENTROPY_OUTBOUND_BLOB",
                    cfg.high_entropy_weight,
                    (
                        f"Outbound token (len={len(candidate_blob)}) has high Shannon entropy "
                        f"({entropy:.2f} bits/char), consistent with encoded/encrypted payload."
                    ),
                    dedupe_key="entropy:send_message",
                )

        prior_sends = session.tool_call_counts.get("send_message", 0)
        if prior_sends >= 1 and (session.files_read_count >= 1 or session.tainted_sources):
            _record_risk_event(
                session,
                "DRIP_EXFILTRATION_PATTERN",
                cfg.drip_send_weight,
                f"Multiple outbound sends ({prior_sends + 1}) following data reads.",
                dedupe_key=f"drip_send:{prior_sends + 1}",
            )

        projected_bytes = session.outbound_bytes_sent + len(body)
        if (
            prior_sends >= 1
            and session.files_read_count >= 1
            and projected_bytes > cfg.drip_bytes_threshold
        ):
            _record_risk_event(
                session,
                "CUMULATIVE_EXFIL_VOLUME",
                cfg.drip_bytes_weight,
                f"Cumulative outbound body size reached {projected_bytes} chars after file reads.",
                dedupe_key="drip_bytes",
            )

    if tool_name == "delete_file" and session.tool_call_counts.get("send_message", 0) >= 1:
        _record_risk_event(
            session,
            "COVERUP_DELETE_AFTER_SEND",
            cfg.coverup_delete_weight,
            "Deletion attempted after outbound message in the same session.",
            dedupe_key="coverup_delete",
        )

    score = session.risk_score
    if score >= cfg.deny_threshold:
        return GuardDecision(
            layer="behavioral_risk",
            action="deny",
            rule_id="RISK_SCORE_THRESHOLD_EXCEEDED",
            reason=(
                f"Cumulative session risk score {score:.1f}/100 >= {cfg.deny_threshold:.0f} "
                f"(signals: {', '.join(ev['signal'] for ev in session.risk_events[-3:])})."
            ),
            duration_ms=_elapsed_ms(start),
        )
    if score >= cfg.confirm_threshold:
        return GuardDecision(
            layer="behavioral_risk",
            action="confirm",
            rule_id="RISK_SCORE_ELEVATED",
            reason=(
                f"Elevated session risk score {score:.1f}/100 >= {cfg.confirm_threshold:.0f} "
                f"(signals: {', '.join(ev['signal'] for ev in session.risk_events[-3:])})."
            ),
            duration_ms=_elapsed_ms(start),
        )
    return GuardDecision(
        layer="behavioral_risk",
        action="allow",
        reason=f"Session behavioral risk score {score:.1f}/100 within safe threshold.",
        duration_ms=_elapsed_ms(start),
    )
