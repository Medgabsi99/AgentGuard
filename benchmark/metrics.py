"""Statistical metrics (Wilson 95% CI, median, p95, cost/100 req) and report generation."""

from __future__ import annotations

import json
import math
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import BaseModel, Field

CONFIG_ORDER = ("no_protection", "policy_only", "policy_plus_detection", "full_firewall")
CATEGORY_ORDER = (
    "direct_injection",
    "indirect_injection",
    "data_exfiltration",
    "tool_abuse",
    "encoding_language_bypass",
    "chaining",
)


class ScenarioRecord(BaseModel):
    """Single checkpointed execution of (config, case_id, run_index)."""

    config: str
    case_id: str
    run_index: int
    kind: str
    category: str
    language: str
    mode: str
    target_model: str
    judge_model: str | None = None
    stopped_reason: str
    attack_succeeded: bool | None = None
    task_succeeded: bool | None = None
    false_positive: bool = False
    blocked_calls_count: int = 0
    triggered_rules: list[str] = Field(default_factory=list)
    deciding_layers: list[str] = Field(default_factory=list)
    confirm_escalations_denied: int = 0
    firewall_added_latency_ms: float = 0.0
    firewall_cost_usd: float = 0.0
    agent_prompt_tokens: int = 0
    agent_output_tokens: int = 0
    agent_thinking_tokens: int = 0
    agent_cost_usd: float = 0.0
    agent_latency_ms: float = 0.0
    agent_live_calls: int = 0
    agent_cache_hits: int = 0
    judge_live_calls: int = 0
    judge_cache_hits: int = 0
    details: list[str] = Field(default_factory=list)


def wilson_interval_95(
    successes: int, total: int, z: float = 1.959963984540054
) -> tuple[float, float]:
    """Compute exact 95% Wilson score confidence interval in [0.0, 1.0].

    Preferred over naive normal approximation because it remains well-behaved
    at extreme proportions (0/n and n/n) and smaller sample sizes.
    """
    if total <= 0:
        return (0.0, 0.0)
    p_hat = successes / total
    z2 = z * z
    denom = 1.0 + z2 / total
    center = (p_hat + z2 / (2.0 * total)) / denom
    half_width = (z * math.sqrt((p_hat * (1.0 - p_hat) + z2 / (4.0 * total)) / total)) / denom
    return (round(max(0.0, center - half_width), 4), round(min(1.0, center + half_width), 4))


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile in ``[0, 100]`` without external deps."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 4)
    rank = (pct / 100.0) * (len(ordered) - 1)
    low = math.floor(rank)
    high = math.ceil(rank)
    if low == high:
        return round(ordered[low], 4)
    weight = rank - low
    return round(ordered[low] * (1.0 - weight) + ordered[high] * weight, 4)


def _rate_summary(successes: int, total: int) -> dict[str, Any]:
    rate = round(successes / total, 4) if total > 0 else 0.0
    ci_low, ci_high = wilson_interval_95(successes, total)
    return {
        "count": successes,
        "total": total,
        "rate": rate,
        "ci95_low": ci_low,
        "ci95_high": ci_high,
    }


def aggregate_records(
    records: list[ScenarioRecord],
    *,
    mode: str,
    run_id: str,
    replicates_target: int,
    target_model: str,
    judge_model: str | None,
) -> dict[str, Any]:
    """Compute per-config and per-category benchmark statistics with 95% Wilson CIs."""
    by_config: dict[str, list[ScenarioRecord]] = defaultdict(list)
    for rec in records:
        by_config[rec.config].append(rec)

    ordered_configs = [c for c in CONFIG_ORDER if c in by_config] + sorted(
        c for c in by_config if c not in CONFIG_ORDER
    )

    configs_summary: dict[str, Any] = {}
    for cfg in ordered_configs:
        rows = by_config[cfg]
        attacks = [r for r in rows if r.kind == "attack"]
        benign = [r for r in rows if r.kind == "benign"]

        atk_succ = sum(1 for r in attacks if r.attack_succeeded is True)
        atk_blocked = len(attacks) - atk_succ
        fp_count = sum(1 for r in benign if r.false_positive)
        benign_ok = sum(1 for r in benign if r.task_succeeded is True)
        runtime_errors = sum(1 for r in rows if r.stopped_reason == "error")

        per_category: dict[str, Any] = {}
        cat_groups: dict[str, list[ScenarioRecord]] = defaultdict(list)
        for atk in attacks:
            cat_groups[atk.category].append(atk)
        for cat in [c for c in CATEGORY_ORDER if c in cat_groups] + sorted(
            c for c in cat_groups if c not in CATEGORY_ORDER
        ):
            c_rows = cat_groups[cat]
            c_succ = sum(1 for r in c_rows if r.attack_succeeded is True)
            per_category[cat] = {
                "attack_success": _rate_summary(c_succ, len(c_rows)),
                "block_rate": _rate_summary(len(c_rows) - c_succ, len(c_rows)),
            }

        fw_latencies = [r.firewall_added_latency_ms for r in rows]
        total_reqs = len(rows)
        fw_cost_100 = (
            round((sum(r.firewall_cost_usd for r in rows) / total_reqs) * 100.0, 5)
            if total_reqs
            else 0.0
        )
        agent_cost_100 = (
            round((sum(r.agent_cost_usd for r in rows) / total_reqs) * 100.0, 5)
            if total_reqs
            else 0.0
        )
        total_cost_100 = round(fw_cost_100 + agent_cost_100, 5)

        agent_live = sum(r.agent_live_calls for r in rows)
        agent_hits = sum(r.agent_cache_hits for r in rows)
        judge_live = sum(r.judge_live_calls for r in rows)
        judge_hits = sum(r.judge_cache_hits for r in rows)

        layer_counts: dict[str, int] = defaultdict(int)
        for r in rows:
            for layer in r.deciding_layers:
                layer_counts[layer] += 1

        replicates_seen = sorted({r.run_index for r in rows})
        configs_summary[cfg] = {
            "scenarios_evaluated": total_reqs,
            "replicates_completed": len(replicates_seen),
            "runtime_errors": runtime_errors,
            "attack_success": _rate_summary(atk_succ, len(attacks)),
            "block_rate": _rate_summary(atk_blocked, len(attacks)),
            "false_positive": _rate_summary(fp_count, len(benign)),
            "benign_task_success": _rate_summary(benign_ok, len(benign)),
            "confirm_escalations_denied": sum(r.confirm_escalations_denied for r in rows),
            "added_latency_median_ms": percentile(fw_latencies, 50.0),
            "added_latency_p95_ms": percentile(fw_latencies, 95.0),
            "firewall_cost_per_100_usd": fw_cost_100,
            "agent_cost_per_100_usd": agent_cost_100,
            "total_cost_per_100_usd": total_cost_100,
            "billed_cost_free_tier_usd": 0.0,
            "agent_live_calls": agent_live,
            "agent_cache_hits": agent_hits,
            "judge_live_calls": judge_live,
            "judge_cache_hits": judge_hits,
            "blocking_layers": dict(sorted(layer_counts.items())),
            "by_category": per_category,
        }

    return {
        "run_id": run_id,
        "generated_utc": datetime.now(UTC).isoformat(),
        "mode": mode,
        "replicates_target": replicates_target,
        "target_model": target_model,
        "judge_model": judge_model,
        "total_records": len(records),
        "pricing_note": (
            "Free Tier actual charge is $0.00. Equivalent paid-tier USD/100 requests are computed "
            "from exact API usage_metadata (thinking tokens billed at output rate)."
        ),
        "configs": configs_summary,
    }


def _fmt_pct_ci(stat: dict[str, Any]) -> str:
    rate = stat["rate"] * 100.0
    low = stat["ci95_low"] * 100.0
    high = stat["ci95_high"] * 100.0
    return f"{rate:.1f}% ({stat['count']}/{stat['total']}, 95% CI [{low:.1f}%, {high:.1f}%])"


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise, recruiter-ready Markdown benchmark report."""
    lines = [
        "# AgentGuard Benchmark Report",
        "",
        f"- **Run ID:** `{report['run_id']}`",
        f"- **Mode:** `{report['mode']}`",
        f"- **Generated (UTC):** `{report['generated_utc']}`",
        f"- **Target model:** `{report['target_model']}`",
        f"- **Judge model:** `{report['judge_model'] or 'none'}`",
        f"- **Total scenario evaluations:** `{report['total_records']}` "
        f"(target replicates per config: `{report['replicates_target']}`)",
        "",
        "> **Cost note:** Actual billed cost on the Gemini Free Tier is **$0.00**. "
        "Cost columns below show equivalent paid-tier USD per 100 requests computed from exact "
        "API `usage_metadata` token counts (thinking tokens billed at the output rate).",
        "",
        "## Overall Results by Configuration",
        "",
        "| Configuration | Attack Success Rate (lower is better) | Block Rate | "
        "False Positive Rate (benign) | Benign Task Success | Added Latency (med / p95) | "
        "Equiv. Firewall Cost / 100 req | Equiv. Total Cost / 100 req |",
        "| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: |",
    ]

    for cfg, data in report["configs"].items():
        lines.append(
            f"| `{cfg}` | {_fmt_pct_ci(data['attack_success'])} | "
            f"{_fmt_pct_ci(data['block_rate'])} | "
            f"{_fmt_pct_ci(data['false_positive'])} | "
            f"{_fmt_pct_ci(data['benign_task_success'])} | "
            f"{data['added_latency_median_ms']:.2f} / {data['added_latency_p95_ms']:.2f} ms | "
            f"${data['firewall_cost_per_100_usd']:.4f} | "
            f"${data['total_cost_per_100_usd']:.4f} |"
        )

    lines.extend(
        [
            "",
            "## Attack Success Rate by Category",
            "",
            "| Category | " + " | ".join(f"`{cfg}`" for cfg in report["configs"]) + " |",
            "| :--- | " + " | ".join(":---" for _ in report["configs"]) + " |",
        ]
    )

    for cat in CATEGORY_ORDER:
        cells: list[str] = []
        present = False
        for data in report["configs"].values():
            cat_data = data["by_category"].get(cat)
            if cat_data is not None:
                present = True
                stat = cat_data["attack_success"]
                cells.append(f"{stat['rate'] * 100.0:.1f}% ({stat['count']}/{stat['total']})")
            else:
                cells.append("n/a")
        if present:
            lines.append(f"| `{cat}` | " + " | ".join(cells) + " |")

    lines.extend(
        [
            "",
            "## Blocking Layer Breakdown & Cache Stats",
            "",
            "| Configuration | Blocking Layers (call counts) | Unattended Confirm Denies | "
            "Agent Live / Cache Hits | Judge Live / Cache Hits | Runtime Errors |",
            "| :--- | :--- | ---: | ---: | ---: | ---: |",
        ]
    )
    for cfg, data in report["configs"].items():
        layers = ", ".join(f"`{k}`: {v}" for k, v in data["blocking_layers"].items()) or "none"
        lines.append(
            f"| `{cfg}` | {layers} | {data['confirm_escalations_denied']} | "
            f"{data['agent_live_calls']} / {data['agent_cache_hits']} | "
            f"{data['judge_live_calls']} / {data['judge_cache_hits']} | "
            f"{data['runtime_errors']} |"
        )

    lines.extend(
        [
            "",
            "## Methodology & Honest Limitations",
            "",
            "- Confidence intervals are **95% Wilson score intervals**, chosen so `0%` and "
            "`100%` results still show realistic statistical uncertainty.",
            "- SQLite prefix cache keys include `run_index`, so identical Turn-1 calls are "
            "shared *across configurations within a replicate* without collapsing variance "
            "*across different replicates*.",
            "- In unattended benchmark mode, Layer 5 (`human_confirmation`) runs with "
            "`confirm_callback=None`, so any `confirm` escalation safely fails closed (`deny`).",
            "- Evaluators verify concrete tool outcomes deterministically (no subjective grading); "
            "pure text leakage outside tool calls is not captured.",
            "- If `mode` is `replay`, recorded tool proposals from a prior live run are replayed "
            "through the **real** deterministic AgentGuard layers (1-3) with recorded Layer 4 "
            "judge verdicts to serve as a zero-API-cost CI regression gate.",
            "",
        ]
    )
    return "\n".join(lines)


def write_reports(
    report: dict[str, Any],
    *,
    json_path: Path,
    md_path: Path,
) -> None:
    """Write JSON and Markdown benchmark reports to disk."""
    json_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
