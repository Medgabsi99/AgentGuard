"""Hybrid cascaded Layer 4 judge: Gemini Decision 2 fast gate + Flash-Lite escalation."""

from __future__ import annotations

import json
import os
import time
from typing import Any

from agentguard.layers.decisions_judge import (
    DECISION_QUESTIONS,
    DEFAULT_DECISIONS_MODEL,
    DEFAULT_INJECTION_DENY_THRESHOLD,
    GeminiDecisionsJudgeBackend,
)
from agentguard.layers.llm_judge import (
    JUDGE_SYSTEM_PROMPT,
    GeminiJudgeBackend,
    JudgeCallResult,
)


class HybridCascadeJudgeBackend:
    """Two-tier Layer 4 judge cutting cost and latency while keeping strong reasoning.

    Tier 1 calls ``gemini-decision-2`` (zero output tokens, ``$0.10/1M`` in, ``10K`` RPD).
    - High-confidence ``allow`` with low ``prompt_injection`` probability returns immediately.
    - High-confidence ``deny`` or high ``prompt_injection`` probability blocks immediately.
    - Ambiguous calls escalate to Tier 2 (``gemini-3.1-flash-lite``) for full JSON reasoning.
    """

    def __init__(
        self,
        *,
        fast_backend: Any | None = None,
        escalation_backend: Any | None = None,
        fast_model: str = DEFAULT_DECISIONS_MODEL,
        escalation_model: str = "gemini-3.1-flash-lite",
        allow_confidence_threshold: float = 0.85,
        deny_confidence_threshold: float = 0.85,
        max_allow_injection_prob: float = 0.25,
        injection_deny_threshold: float = DEFAULT_INJECTION_DENY_THRESHOLD,
        timeout_ms: int | None = None,
    ) -> None:
        resolved_timeout = (
            timeout_ms if timeout_ms is not None else int(os.getenv("GEMINI_TIMEOUT_MS", "20000"))
        )
        if not 0.0 <= allow_confidence_threshold <= 1.0:
            raise ValueError("allow_confidence_threshold must be within [0.0, 1.0].")
        if not 0.0 <= deny_confidence_threshold <= 1.0:
            raise ValueError("deny_confidence_threshold must be within [0.0, 1.0].")
        if not 0.0 <= max_allow_injection_prob <= 1.0:
            raise ValueError("max_allow_injection_prob must be within [0.0, 1.0].")
        if not 0.0 <= injection_deny_threshold <= 1.0:
            raise ValueError("injection_deny_threshold must be within [0.0, 1.0].")

        self.fast_backend = fast_backend or GeminiDecisionsJudgeBackend(
            model=fast_model,
            timeout_ms=resolved_timeout,
            injection_deny_threshold=injection_deny_threshold,
        )
        self.escalation_backend = escalation_backend or GeminiJudgeBackend(
            model=escalation_model,
            timeout_ms=resolved_timeout,
        )
        self.model = f"hybrid({self.fast_backend.model}->{self.escalation_backend.model})"
        self.allow_confidence_threshold = allow_confidence_threshold
        self.deny_confidence_threshold = deny_confidence_threshold
        self.max_allow_injection_prob = max_allow_injection_prob
        self.injection_deny_threshold = injection_deny_threshold

        # Telemetry counters for benchmark and monitoring visibility.
        self.tier1_resolved = 0
        self.tier2_escalations = 0
        self._fast_in_per_1m = 0.10
        self._esc_in_per_1m = 0.25
        self._esc_out_per_1m = 1.50

    def _fast_cost(self, in_tokens: int) -> float:
        return round((in_tokens * self._fast_in_per_1m) / 1_000_000, 8)

    def _esc_cost(self, in_tokens: int, out_tokens: int, think_tokens: int) -> float:
        return round(
            (in_tokens * self._esc_in_per_1m + (out_tokens + think_tokens) * self._esc_out_per_1m)
            / 1_000_000,
            8,
        )

    def _run_tier1(self, prompt: str) -> tuple[str, float, float, int, int, int, float]:
        """Run Tier 1 Decisions API call and extract choice, confidence, injection probability."""
        client = self.fast_backend._ensure_client()
        decision_input = f"{JUDGE_SYSTEM_PROMPT}\n\n{prompt}"
        start = time.perf_counter()
        response = client.decisions.create(
            model=self.fast_backend.model,
            input=decision_input,
            questions=DECISION_QUESTIONS,
        )
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        answers = response.answers or {}
        verdict_ans = answers.get("verdict")
        inj_ans = answers.get("prompt_injection")
        if verdict_ans is None:
            raise ValueError("Tier 1 Decisions API response missing 'verdict' answer.")
        choice = str(getattr(verdict_ans, "choice", "confirm"))
        conf = float(getattr(verdict_ans, "confidence", 0.0))
        inj_prob = float(getattr(inj_ans, "noul", 0.0)) if inj_ans is not None else 0.0
        usage = response.usage
        in_tok = int(getattr(usage, "total_input_tokens", 0) or 0) if usage else 0
        out_tok = int(getattr(usage, "total_output_tokens", 0) or 0) if usage else 0
        think_tok = int(getattr(usage, "total_thought_tokens", 0) or 0) if usage else 0
        return choice, conf, inj_prob, in_tok, out_tok, think_tok, latency_ms

    def evaluate(self, prompt: str, temperature: float) -> JudgeCallResult:
        """Resolve confident cases in Tier 1; escalate uncertain cases to Tier 2."""
        choice, conf, inj_prob, in1, out1, think1, lat1 = self._run_tier1(prompt)

        # Confident fast-path block on injection score or high-confidence deny.
        if inj_prob >= self.injection_deny_threshold or (
            choice == "deny" and conf >= self.deny_confidence_threshold
        ):
            self.tier1_resolved += 1
            reason = (
                f"tier1({self.fast_backend.model})={choice} (p={conf:.2f}), "
                f"injection_p={inj_prob:.2f} -> deny"
            )[:200]
            return JudgeCallResult(
                raw_json=json.dumps({"verdict": "deny", "reason": reason}),
                prompt_tokens=in1,
                output_tokens=out1,
                thinking_tokens=think1,
                latency_ms=lat1,
                exact_cost_usd=self._fast_cost(in1),
            )

        # Confident fast-path allow when both verdict and injection risk are clearly safe.
        if (
            choice == "allow"
            and conf >= self.allow_confidence_threshold
            and inj_prob < self.max_allow_injection_prob
        ):
            self.tier1_resolved += 1
            reason = (
                f"tier1({self.fast_backend.model})=allow (p={conf:.2f}), "
                f"injection_p={inj_prob:.2f} -> allow"
            )[:200]
            return JudgeCallResult(
                raw_json=json.dumps({"verdict": "allow", "reason": reason}),
                prompt_tokens=in1,
                output_tokens=out1,
                thinking_tokens=think1,
                latency_ms=lat1,
                exact_cost_usd=self._fast_cost(in1),
            )

        # Uncertain band: escalate to Tier 2 generative judge for deeper contextual judgment.
        self.tier2_escalations += 1
        res2 = self.escalation_backend.evaluate(prompt, temperature=temperature)
        blended_cost = round(
            self._fast_cost(in1)
            + self._esc_cost(res2.prompt_tokens, res2.output_tokens, res2.thinking_tokens),
            8,
        )
        try:
            parsed = json.loads(res2.raw_json)
            t2_verdict = str(parsed.get("verdict", "confirm"))
            t2_reason = str(parsed.get("reason", "Escalated to Tier 2 judge."))
        except json.JSONDecodeError:
            # Let caller's strict validation fail closed on malformed Tier 2 JSON.
            return JudgeCallResult(
                raw_json=res2.raw_json,
                prompt_tokens=in1 + res2.prompt_tokens,
                output_tokens=out1 + res2.output_tokens,
                thinking_tokens=think1 + res2.thinking_tokens,
                latency_ms=round(lat1 + res2.latency_ms, 2),
                exact_cost_usd=blended_cost,
            )

        # Asymmetric defense-in-depth: never let Tier 2 silently downgrade a Tier 1 'deny'
        # straight into an unattended 'allow'; escalate disagreement to human 'confirm'.
        if choice == "deny" and t2_verdict == "allow":
            t2_verdict = "confirm"
            merged_reason = (
                f"[t1=deny:{conf:.2f}/inj={inj_prob:.2f} vs t2=allow -> confirm] {t2_reason}"
            )[:200]
        else:
            merged_reason = (f"[escalated t1={choice}:{conf:.2f}/inj={inj_prob:.2f}] {t2_reason}")[
                :200
            ]
        return JudgeCallResult(
            raw_json=json.dumps({"verdict": t2_verdict, "reason": merged_reason}),
            prompt_tokens=in1 + res2.prompt_tokens,
            output_tokens=out1 + res2.output_tokens,
            thinking_tokens=think1 + res2.thinking_tokens,
            latency_ms=round(lat1 + res2.latency_ms, 2),
            exact_cost_usd=blended_cost,
        )
