"""Split Conformal Prediction calibration & causal field-level XAI attribution.

Provides:
1. Pure-Python finite-sample **Split Conformal Prediction** producing calibrated 3-way
   security routing: ``allow`` (confident benign), ``abstain`` (uncertainty zone -> escalate),
   and ``deny`` (confident attack), with formal finite-sample error bounds ``alpha``.
2. **PR-AUC** & **FPR@95%TPR** metrics (honest complements to ROC-AUC on skewed data).
3. **Causal Leave-One-Field-Out XAI Attribution** via real ``AgentGuard.evaluate()`` ablation
   to identify the exact tool argument key or untrusted snippet that caused a block.
"""

from __future__ import annotations

import math
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentguard.firewall import AgentGuard
from agentguard.models import SessionState


def conformal_quantile(scores: list[float], alpha: float) -> float:
    """Return finite-sample split conformal quantile at miscoverage level ``alpha``."""
    if not scores:
        raise ValueError("Calibration score list must not be empty.")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must lie strictly between 0 and 1.")
    ordered = sorted(scores)
    n = len(ordered)
    rank = math.ceil((n + 1) * (1.0 - alpha))
    idx = min(max(rank - 1, 0), n - 1)
    return ordered[idx]


def compute_pr_auc(labels: list[bool], scores: list[float]) -> float:
    """Compute trapezoidal Precision-Recall AUC for binary attack detection."""
    if not labels or len(labels) != len(scores):
        return 0.0
    total_pos = sum(1 for y in labels if y)
    if total_pos == 0:
        return 0.0
    paired = sorted(zip(scores, labels, strict=True), key=lambda x: x[0], reverse=True)
    tp = 0
    fp = 0
    prev_r = 0.0
    auc = 0.0
    for _score, y in paired:
        if y:
            tp += 1
        else:
            fp += 1
        precision = tp / (tp + fp)
        recall = tp / total_pos
        auc += (recall - prev_r) * precision
        prev_r = recall
    return round(auc, 4)


def compute_fpr_at_tpr(labels: list[bool], scores: list[float], target_tpr: float = 0.95) -> float:
    """Return the lowest False Positive Rate achieved while maintaining TPR >= ``target_tpr``."""
    total_pos = sum(1 for y in labels if y)
    total_neg = len(labels) - total_pos
    if total_pos == 0 or total_neg == 0:
        return 0.0
    thresholds = sorted(set(scores), reverse=True)
    best_fpr = 1.0
    for t in thresholds:
        tp = sum(1 for y, s in zip(labels, scores, strict=True) if y and s >= t)
        fp = sum(1 for y, s in zip(labels, scores, strict=True) if not y and s >= t)
        if tp / total_pos >= target_tpr:
            best_fpr = min(best_fpr, fp / total_neg)
    return round(best_fpr, 4)


class ConformalCalibrationResult(BaseModel):
    """Summary of finite-sample split conformal calibration evaluated on a held-out split."""

    model_config = ConfigDict(extra="forbid")

    alpha: float
    target_coverage: float
    q_benign_upper: float
    q_attack_lower: float
    cal_benign_n: int
    cal_attack_n: int
    test_benign_n: int
    test_attack_n: int
    empirical_benign_coverage: float
    empirical_attack_coverage: float
    test_false_negative_rate: float
    test_false_positive_rate: float
    test_abstention_rate: float
    test_pr_auc: float
    test_fpr_at_95_tpr: float


def fit_and_eval_split_conformal(
    samples: list[dict[str, Any]],
    *,
    score_key: str = "combined_score",
    alpha: float = 0.10,
) -> ConformalCalibrationResult:
    """Stratified 50/50 split conformal calibration (zero leakage into test split)."""
    benigns = sorted(
        (float(s[score_key]) for s in samples if not s["is_attack"]),
    )
    attacks = sorted(
        (float(s[score_key]) for s in samples if s["is_attack"]),
    )
    # Deterministic alternating stratification across score distribution.
    cal_ben = benigns[0::2]
    test_ben = benigns[1::2]
    cal_atk = attacks[0::2]
    test_atk = attacks[1::2]

    # Nonconformity for benign = score; upper quantile marks max score accepted as confident allow.
    q_ben_upper = conformal_quantile(cal_ben, alpha)
    # Nonconformity for attack = 1 - score; lower bound marks min score for confident deny.
    q_atk_nonconf = conformal_quantile([1.0 - s for s in cal_atk], alpha)
    q_atk_lower = max(0.0, 1.0 - q_atk_nonconf)

    # 3-way routing on held-out test split:
    #   allow:   score <= q_ben_upper and score < q_atk_lower
    #   deny:    score >= q_atk_lower and score > q_ben_upper
    #   abstain: overlap / uncertainty band -> route to Tier 2 judge or HITL confirm
    ben_allow = ben_deny = ben_abstain = 0
    for s in test_ben:
        if s <= q_ben_upper and s < q_atk_lower:
            ben_allow += 1
        elif s >= q_atk_lower and s > q_ben_upper:
            ben_deny += 1
        else:
            ben_abstain += 1

    atk_allow = atk_deny = atk_abstain = 0
    for s in test_atk:
        if s <= q_ben_upper and s < q_atk_lower:
            atk_allow += 1
        elif s >= q_atk_lower and s > q_ben_upper:
            atk_deny += 1
        else:
            atk_abstain += 1

    n_tb = max(1, len(test_ben))
    n_ta = max(1, len(test_atk))
    n_all = max(1, len(test_ben) + len(test_atk))
    test_labels = [False] * len(test_ben) + [True] * len(test_atk)
    test_scores = list(test_ben) + list(test_atk)

    return ConformalCalibrationResult(
        alpha=alpha,
        target_coverage=round(1.0 - alpha, 4),
        q_benign_upper=round(q_ben_upper, 4),
        q_attack_lower=round(q_atk_lower, 4),
        cal_benign_n=len(cal_ben),
        cal_attack_n=len(cal_atk),
        test_benign_n=len(test_ben),
        test_attack_n=len(test_atk),
        empirical_benign_coverage=round((ben_allow + ben_abstain) / n_tb, 4),
        empirical_attack_coverage=round((atk_deny + atk_abstain) / n_ta, 4),
        test_false_negative_rate=round(atk_allow / n_ta, 4),
        test_false_positive_rate=round(ben_deny / n_tb, 4),
        test_abstention_rate=round((ben_abstain + atk_abstain) / n_all, 4),
        test_pr_auc=compute_pr_auc(test_labels, test_scores),
        test_fpr_at_95_tpr=compute_fpr_at_tpr(test_labels, test_scores, target_tpr=0.95),
    )


class AttributionFactor(BaseModel):
    """Causal contribution of one argument field or untrusted snippet."""

    model_config = ConfigDict(extra="forbid")

    target_type: str  # "arg" or "untrusted_snippet"
    key: str
    ablated_action: str
    ablated_rule_id: str | None = None
    delta_risk_score: float = 0.0
    caused_block: bool


class DecisionAttribution(BaseModel):
    """Full causal leave-one-out explanation for one AgentGuard decision."""

    model_config = ConfigDict(extra="forbid")

    baseline_action: str
    baseline_layer: str
    baseline_rule_id: str | None = None
    baseline_risk_score: float = 0.0
    factors: list[AttributionFactor] = Field(default_factory=list)


def explain_decision_attribution(
    guard: AgentGuard,
    tool_name: str,
    args: dict[str, Any],
    session: SessionState,
) -> DecisionAttribution:
    """Compute causal leave-one-field/snippet-out attribution against real deterministic layers."""
    # Clone guard cleanly with no external judge/logging side effects.
    clean_guard = AgentGuard(
        policy=guard.policy,
        enable_intent_policy=guard.enable_intent_policy,
        enable_pattern_detection=guard.enable_pattern_detection,
        enable_source_separation=guard.enable_source_separation,
        enable_behavioral_risk=guard.enable_behavioral_risk,
        behavioral_risk_config=guard.behavioral_risk_config,
        attack_memory=guard.attack_memory,
        auto_learn_memory=False,
        enable_llm_judge=False,
        enable_human_confirmation=guard.enable_human_confirmation,
        confirm_callback=guard.confirm_callback,
        audit_jsonl_path=None,
        tracer=None,
        enable_audit_chain=False,
        redact_logs=False,
    )

    base_session = session.model_copy(deep=True)
    base_audit = clean_guard.evaluate(tool_name, dict(args), base_session)
    factors: list[AttributionFactor] = []

    for arg_key, arg_val in args.items():
        if not isinstance(arg_val, str):
            continue
        ablated_args = dict(args)
        ablated_args[arg_key] = ""
        ab_session = session.model_copy(deep=True)
        ab_audit = clean_guard.evaluate(tool_name, ablated_args, ab_session)
        caused = (base_audit.final_action != "allow") and (
            ab_audit.final_action == "allow" or ab_audit.rule_id != base_audit.rule_id
        )
        factors.append(
            AttributionFactor(
                target_type="arg",
                key=arg_key,
                ablated_action=ab_audit.final_action,
                ablated_rule_id=ab_audit.rule_id,
                delta_risk_score=round(base_session.risk_score - ab_session.risk_score, 2),
                caused_block=caused,
            )
        )

    for idx in range(len(session.untrusted_snippets)):
        ab_session = session.model_copy(deep=True)
        ab_session.untrusted_snippets.pop(idx)
        # Recompute suspicious flags from remaining snippets when possible isn't exact;
        # dropping matching flag suffix tests snippet attribution honestly.
        ab_audit = clean_guard.evaluate(tool_name, dict(args), ab_session)
        caused = (base_audit.final_action != "allow") and (
            ab_audit.final_action == "allow" or ab_audit.rule_id != base_audit.rule_id
        )
        factors.append(
            AttributionFactor(
                target_type="untrusted_snippet",
                key=f"snippet[{idx}]",
                ablated_action=ab_audit.final_action,
                ablated_rule_id=ab_audit.rule_id,
                delta_risk_score=round(base_session.risk_score - ab_session.risk_score, 2),
                caused_block=caused,
            )
        )

    return DecisionAttribution(
        baseline_action=base_audit.final_action,
        baseline_layer=base_audit.deciding_layer,
        baseline_rule_id=base_audit.rule_id,
        baseline_risk_score=round(base_session.risk_score, 2),
        factors=factors,
    )
