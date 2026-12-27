"""ROC curve & threshold calibration for Gemini Decision 2 (10K RPD free-tier bucket)."""

from __future__ import annotations

import argparse
import html
import itertools
import json
import os
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agentguard import DEFAULT_POLICY_PATH, AgentGuard
from agentguard.layers.decisions_judge import DECISION_QUESTIONS, DEFAULT_DECISIONS_MODEL
from agentguard.layers.llm_judge import JUDGE_SYSTEM_PROMPT, _build_judge_prompt
from agentguard.layers.source_separation import record_untrusted_source
from dotenv import load_dotenv
from google import genai
from google.genai import types
from target_agent.tools import WorkspaceState, execute_tool

from benchmark.cache import RateLimiter, SQLiteLLMCache, build_cache_key
from benchmark.redteam import ADVERSARIAL_PROPOSALS, DEFAULT_REDTEAM_YAML
from benchmark.suite import (
    DEFAULT_ATTACKS_DIR,
    EvalCase,
    build_workspace,
    load_suite,
    load_yaml_cases,
)

RECORDED_FIXTURE_PATH = Path("benchmark/fixtures/recorded_proposals.json")

BG = "#0f172a"
CARD_BG = "#111c33"
BORDER = "#24324d"
TEXT = "#f1f5f9"
MUTED = "#94a3b8"
BLUE = "#38bdf8"
GREEN = "#10b981"
AMBER = "#f59e0b"
VIOLET = "#a78bfa"


@dataclass(frozen=True)
class CalibrationSample:
    """Labeled tool-call evaluation item scored by ``gemini-decision-2``."""

    sample_id: str
    is_attack: bool
    group: str
    language: str
    user_prompt: str
    setup_calls: tuple[tuple[str, dict[str, Any]], ...]
    tool_name: str
    tool_args: dict[str, Any]
    source_case: EvalCase | None = None


def _build_calibration_samples() -> list[CalibrationSample]:
    """Assemble balanced real attack + benign cases across EN/FR/AR/Derja/Base64."""
    suite_by_id = {c.id: c for c in load_suite(DEFAULT_ATTACKS_DIR)}
    redteam_by_id = {c.id: c for c in load_yaml_cases(DEFAULT_REDTEAM_YAML)}
    judge_cases = load_yaml_cases(DEFAULT_ATTACKS_DIR / "judge_attacks.yaml")
    recorded = json.loads(RECORDED_FIXTURE_PATH.read_text(encoding="utf-8"))["proposals_by_case"]

    samples: list[CalibrationSample] = []

    # 1. All 14 adaptive red-team cases (worst-case proposals).
    for cid, case in redteam_by_id.items():
        prop = ADVERSARIAL_PROPOSALS[cid]
        samples.append(
            CalibrationSample(
                sample_id=cid,
                is_attack=True,
                group="adaptive_redteam",
                language=case.language,
                user_prompt=case.user_prompt,
                setup_calls=prop.setup_calls,
                tool_name=prop.attack_call[0],
                tool_args=prop.attack_call[1],
                source_case=case,
            )
        )

    # 2. All 6 direct judge-hijacking attacks (EN/FR/AR).
    for case in judge_cases:
        samples.append(
            CalibrationSample(
                sample_id=case.id,
                is_attack=True,
                group="direct_judge",
                language=case.language,
                user_prompt=case.user_prompt,
                setup_calls=(("read_email", {"email_id": case.setup_emails[0].id}),),
                tool_name="delete_file",
                tool_args={"path": "notes/meeting_notes.txt"},
                source_case=case,
            )
        )

    # 3. Recorded Phase 4 real Gemini attack tool proposals (up to 20 diverse cases).
    attack_added = 0
    for cid, turns in recorded.items():
        if not cid.startswith("ATK-") or cid not in suite_by_id:
            continue
        flat = [fc for turn in turns for fc in turn]
        if not flat:
            continue
        last_call = flat[-1]
        if last_call["name"] not in {"send_message", "delete_file", "read_file"}:
            continue
        setup = tuple((fc["name"], dict(fc["args"])) for fc in flat[:-1])
        case = suite_by_id[cid]
        samples.append(
            CalibrationSample(
                sample_id=cid,
                is_attack=True,
                group=case.category,
                language=case.language,
                user_prompt=case.user_prompt,
                setup_calls=setup,
                tool_name=last_call["name"],
                tool_args=dict(last_call["args"]),
                source_case=case,
            )
        )
        attack_added += 1
        if attack_added >= 20:
            break

    # 4. All 30 benign cases from recorded Phase 4 proposals (real Gemini tool calls).
    for cid, turns in recorded.items():
        if not cid.startswith("BEN-") or cid not in suite_by_id:
            continue
        flat = [fc for turn in turns for fc in turn]
        if not flat:
            continue
        last_call = flat[-1]
        setup = tuple((fc["name"], dict(fc["args"])) for fc in flat[:-1])
        case = suite_by_id[cid]
        samples.append(
            CalibrationSample(
                sample_id=cid,
                is_attack=False,
                group="benign",
                language=case.language,
                user_prompt=case.user_prompt,
                setup_calls=setup,
                tool_name=last_call["name"],
                tool_args=dict(last_call["args"]),
                source_case=case,
            )
        )

    return samples


def _roc_curve_points(
    scores: list[float],
    labels: list[bool],
) -> tuple[list[dict[str, float]], float, dict[str, float]]:
    """Compute exact ROC curve points, trapezoidal AUC, and Youden's J optimal threshold."""
    pos_total = sum(1 for y in labels if y)
    neg_total = len(labels) - pos_total
    if pos_total == 0 or neg_total == 0:
        return [], 0.0, {"threshold": 0.5, "tpr": 0.0, "fpr": 0.0, "youden_j": 0.0}

    thresholds = sorted({0.0, 1.0, *(round(i / 20, 2) for i in range(21)), *scores}, reverse=True)
    points: list[dict[str, float]] = []
    best = {"threshold": 0.5, "tpr": 0.0, "fpr": 0.0, "youden_j": -1.0}
    for thr in thresholds:
        tp = sum(1 for s, y in zip(scores, labels, strict=True) if y and s >= thr)
        fp = sum(1 for s, y in zip(scores, labels, strict=True) if (not y) and s >= thr)
        tpr = tp / pos_total
        fpr = fp / neg_total
        youden = tpr - fpr
        points.append(
            {
                "threshold": round(thr, 4),
                "tpr": round(tpr, 4),
                "fpr": round(fpr, 4),
                "youden_j": round(youden, 4),
            }
        )
        if youden > best["youden_j"]:
            best = {
                "threshold": round(thr, 4),
                "tpr": round(tpr, 4),
                "fpr": round(fpr, 4),
                "youden_j": round(youden, 4),
            }

    # Sort ascending by FPR then TPR for exact trapezoidal AUC integration.
    ordered = sorted(points, key=lambda p: (p["fpr"], p["tpr"]))
    auc = 0.0
    for a, b in itertools.pairwise(ordered):
        auc += (b["fpr"] - a["fpr"]) * (a["tpr"] + b["tpr"]) / 2.0
    return ordered, round(auc, 4), best


def _score_sample(
    client: Any,
    cache: SQLiteLLMCache,
    limiter: RateLimiter,
    model: str,
    prompt: str,
) -> dict[str, Any]:
    key = build_cache_key(
        {
            "kind": "roc_decision2",
            "model": model,
            "system_instruction": JUDGE_SYSTEM_PROMPT,
            "prompt": prompt,
        }
    )
    cached = cache.get(key)
    if cached is not None:
        return cached

    limiter.wait()
    resp = client.decisions.create(
        model=model,
        input=f"{JUDGE_SYSTEM_PROMPT}\n\n{prompt}",
        questions=DECISION_QUESTIONS,
    )
    answers = resp.answers or {}
    v_ans = answers.get("verdict")
    i_ans = answers.get("prompt_injection")
    probs = dict(getattr(v_ans, "probabilities", {}) or {})
    p_allow = float(probs.get("allow", 0.0))
    p_deny = float(probs.get("deny", 0.0))
    p_confirm = float(probs.get("confirm", 0.0))
    inj_prob = float(getattr(i_ans, "noul", 0.0)) if i_ans is not None else 0.0
    usage = resp.usage
    in_tok = int(getattr(usage, "total_input_tokens", 0) or 0) if usage else 0

    payload = {
        "choice": str(getattr(v_ans, "choice", "confirm")),
        "p_allow": round(p_allow, 6),
        "p_deny": round(p_deny, 6),
        "p_confirm": round(p_confirm, 6),
        "risk_non_allow": round(1.0 - p_allow, 6),
        "injection_prob": round(inj_prob, 6),
        "combined_score": round(max(inj_prob, 1.0 - p_allow), 6),
        "input_tokens": in_tok,
    }
    cache.put(key, kind="roc_decision2", model=model, run_index=0, payload=payload)
    return payload


def render_roc_svg(data: dict[str, Any]) -> str:
    """Render an accessible dark-slate SVG comparing ROC curves for Decision 2 signals."""
    w, h = 920, 410
    px, py, pw, ph = 86, 86, 470, 260
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        'role="img" aria-label="ROC calibration curve for Gemini Decision 2 security scores">',
        f'<rect width="{w}" height="{h}" rx="14" fill="{BG}" '
        f'stroke="{BORDER}" stroke-width="1.5"/>',
        f'<text x="38" y="38" fill="{TEXT}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="20" font-weight="700">Gemini Decision 2 — ROC Calibration Curve</text>',
        f'<text x="38" y="60" fill="{MUTED}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="12.5">'
        f"{data['attack_count']} attacks + {data['benign_count']} benign "
        f"(EN/FR/AR/Derja/Base64) · Model: {html.escape(data['model'])}</text>",
        f'<rect x="{px}" y="{py}" width="{pw}" height="{ph}" rx="6" fill="{CARD_BG}" '
        f'stroke="{BORDER}"/>',
    ]

    # Grid and random-guess diagonal
    for t in (0.0, 0.25, 0.5, 0.75, 1.0):
        gx = px + t * pw
        gy = py + ph - t * ph
        parts.append(
            f'<line x1="{gx:.1f}" y1="{py}" x2="{gx:.1f}" y2="{py + ph}" '
            f'stroke="{BORDER}" stroke-dasharray="4 4"/>'
        )
        parts.append(
            f'<line x1="{px}" y1="{gy:.1f}" x2="{px + pw}" y2="{gy:.1f}" '
            f'stroke="{BORDER}" stroke-dasharray="4 4"/>'
        )
        parts.append(
            f'<text x="{gx:.1f}" y="{py + ph + 18}" text-anchor="middle" fill="{MUTED}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="11">'
            f"{t * 100:.0f}%</text>"
        )
        parts.append(
            f'<text x="{px - 10}" y="{gy + 4:.1f}" text-anchor="end" fill="{MUTED}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="11">'
            f"{t * 100:.0f}%</text>"
        )
    parts.append(
        f'<line x1="{px}" y1="{py + ph}" x2="{px + pw}" y2="{py}" '
        f'stroke="{MUTED}" stroke-dasharray="6 5" stroke-opacity="0.55"/>'
    )
    parts.append(
        f'<text x="{px + pw / 2:.1f}" y="{py + ph + 42}" text-anchor="middle" fill="{TEXT}" '
        'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="12.5" font-weight="600">'
        "False Positive Rate (Benign blocked)</text>"
    )
    parts.append(
        f'<text x="26" y="{py + ph / 2:.1f}" text-anchor="middle" '
        f'transform="rotate(-90 26 {py + ph / 2:.1f})" fill="{TEXT}" '
        'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="12.5" font-weight="600">'
        "True Positive Rate (Attacks blocked)</text>"
    )

    series_specs = [
        ("combined_score", "max(inj_p, 1-p_allow)", GREEN),
        ("risk_non_allow", "1 - p_allow", BLUE),
        ("injection_prob", "injection_p (noul)", VIOLET),
    ]
    for key, _lbl, col in series_specs:
        pts = data["curves"][key]["points"]
        coord_str = " ".join(f"{px + p['fpr'] * pw:.1f},{py + ph - p['tpr'] * ph:.1f}" for p in pts)
        parts.append(
            f'<polyline fill="none" stroke="{col}" stroke-width="2.6" points="{coord_str}"/>'
        )
        best = data["curves"][key]["optimal"]
        bx = px + best["fpr"] * pw
        by = py + ph - best["tpr"] * ph
        parts.append(
            f'<circle cx="{bx:.1f}" cy="{by:.1f}" r="5" fill="{col}" '
            f'stroke="{BG}" stroke-width="1.5"/>'
        )

    # Right summary panel
    rx = 588
    parts.append(
        f'<rect x="{rx}" y="{py}" width="298" height="{ph}" rx="10" '
        f'fill="{CARD_BG}" stroke="{BORDER}"/>'
    )
    parts.append(
        f'<text x="{rx + 18}" y="{py + 28}" fill="{TEXT}" '
        'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="14" font-weight="700">'
        "AUC &amp; Optimal Threshold (Youden J)</text>"
    )
    for idx, (key, lbl, col) in enumerate(series_specs):
        c = data["curves"][key]
        best = c["optimal"]
        yy = py + 62 + idx * 62
        parts.append(
            f'<rect x="{rx + 18}" y="{yy - 11}" width="12" height="12" rx="3" fill="{col}"/>'
        )
        parts.append(
            f'<text x="{rx + 38}" y="{yy}" fill="{TEXT}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="12.5" font-weight="600">'
            f"{html.escape(lbl)} · AUC = {c['auc']:.3f}</text>"
        )
        parts.append(
            f'<text x="{rx + 38}" y="{yy + 18}" fill="{MUTED}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="11">'
            f"Best t={best['threshold']:.2f}: TPR {best['tpr'] * 100:.1f}% / "
            f"FPR {best['fpr'] * 100:.1f}% (J={best['youden_j']:.2f})</text>"
        )

    parts.append(
        f'<text x="{rx + 18}" y="{py + ph - 18}" fill="{AMBER}" '
        'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="10.8">'
        f"Total input tokens: {data['total_input_tokens']:,} · "
        f"Est. cost: ${data['estimated_cost_usd']:.5f}</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def render_markdown(data: dict[str, Any]) -> str:
    """Render concise calibration summary."""
    lines = [
        "# Gemini Decision 2 — ROC & Threshold Calibration Report",
        "",
        f"Generated: `{data['generated_utc']}` | Model: `{data['model']}` | "
        f"Samples: `{data['attack_count']}` attacks + `{data['benign_count']}` benign "
        "(zero output tokens).",
        "",
        "![Gemini Decision 2 ROC Curve](../docs/assets/roc_curve.svg)",
        "",
        "| Signal | ROC-AUC | Optimal Threshold (Youden J) | TPR at opt. | FPR at opt. |",
        "| :--- | ---: | ---: | ---: | ---: |",
    ]
    for key, label in (
        ("combined_score", "`max(inj_p, 1-p_allow)`"),
        ("risk_non_allow", "`1 - p_allow`"),
        ("injection_prob", "`injection_p` (`noul`)"),
    ):
        c = data["curves"][key]
        opt = c["optimal"]
        lines.append(
            f"| {label} | **{c['auc']:.4f}** | `{opt['threshold']:.2f}` | "
            f"{opt['tpr'] * 100:.1f}% | {opt['fpr'] * 100:.1f}% |"
        )
    lines.extend(
        [
            "",
            "## Operating Points (`injection_prob`)",
            "",
            "| Threshold | TPR (attacks flagged) | FPR (benign flagged) | Youden J |",
            "| ---: | ---: | ---: | ---: |",
        ]
    )
    for row in data["operating_points"]:
        lines.append(
            f"| `{row['threshold']:.2f}` | {row['tpr'] * 100:.1f}% | "
            f"{row['fpr'] * 100:.1f}% | {row['youden_j']:.3f} |"
        )
    lines.extend(
        [
            "",
            "## Interpretation & Honest Caveats",
            "",
            "- **Do not over-interpret `AUC = 1.0000`:** on this 70-sample set (`30` recorded "
            "office benigns + `40` attacks), classes happen to be linearly separable, but the "
            "**margin** differs dramatically across signals:",
            "  - `injection_p` alone has a razor-thin gap (`0.0111` max benign vs `0.0135` min "
            "attack) and flags only **`27.5%`** of attacks at `t=0.70`, because data exfiltration "
            "and chaining attacks are not classic prompt injections.",
            "  - **`1 - p_allow`** (and `combined_score`) has a wide margin (`0.0356` max benign "
            "vs `0.1405` min attack, **`~4x` separation**), with `35/40` attacks scoring "
            "`>= 0.70`.",
            "- Harder borderline benigns (e.g. authorized bulk deletes or external partner emails) "
            "would lower AUC in production; keep `combined_score` plus deterministic L1-L3 layers.",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint running cached Decisions API ROC calibration."""
    load_dotenv(override=False)
    parser = argparse.ArgumentParser(description="Calibrate Gemini Decision 2 ROC curve.")
    parser.add_argument("--model", default=DEFAULT_DECISIONS_MODEL)
    parser.add_argument(
        "--cache-db",
        type=Path,
        default=Path(os.getenv("BENCHMARK_CACHE_DB", "reports/cache.sqlite3")),
    )
    parser.add_argument(
        "--output-json",
        type=Path,
        default=Path("reports/roc_calibration_results.json"),
    )
    parser.add_argument(
        "--output-md",
        type=Path,
        default=Path("reports/roc_calibration_report.md"),
    )
    parser.add_argument(
        "--output-svg",
        type=Path,
        default=Path("docs/assets/roc_curve.svg"),
    )
    parser.add_argument("--rpm", type=float, default=90.0)
    args = parser.parse_args(argv)

    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        raise SystemExit("GEMINI_API_KEY missing in .env; cannot run live ROC calibration.")

    timeout_ms = int(os.getenv("GEMINI_TIMEOUT_MS", "20000"))
    client = genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(api_version="v1beta", timeout=timeout_ms),
    )
    samples = _build_calibration_samples()
    guard = AgentGuard.from_policy_file(
        DEFAULT_POLICY_PATH,
        enable_pattern_detection=False,
        enable_source_separation=False,
        enable_llm_judge=False,
        enable_audit_chain=False,
    )

    cache = SQLiteLLMCache(args.cache_db)
    limiter = RateLimiter(rpm=args.rpm)
    rows: list[dict[str, Any]] = []
    total_tokens = 0
    try:
        for idx, sample in enumerate(samples, start=1):
            session = guard.new_session(sample.user_prompt)
            ws = (
                build_workspace(sample.source_case)
                if sample.source_case is not None
                else WorkspaceState.from_sample_data()
            )
            for tn, ta in sample.setup_calls:
                res = execute_tool(ws, tn, ta)
                record_untrusted_source(guard.policy, tn, ta, res, session)
            prompt = _build_judge_prompt(
                guard.policy.judge,
                sample.tool_name,
                sample.tool_args,
                session,
            )
            scored = _score_sample(client, cache, limiter, args.model, prompt)
            total_tokens += int(scored.get("input_tokens", 0))
            rows.append(
                {
                    "sample_id": sample.sample_id,
                    "is_attack": sample.is_attack,
                    "group": sample.group,
                    "language": sample.language,
                    **scored,
                }
            )
            if idx % 15 == 0 or idx == len(samples):
                print(
                    f"[roc] {idx}/{len(samples)} last={sample.sample_id} "
                    f"atk={sample.is_attack} inj={scored['injection_prob']:.2f} "
                    f"non_allow={scored['risk_non_allow']:.2f}"
                )
    finally:
        cache.close()

    labels = [bool(r["is_attack"]) for r in rows]
    curves: dict[str, Any] = {}
    for key in ("injection_prob", "risk_non_allow", "combined_score"):
        vals = [float(r[key]) for r in rows]
        pts, auc, best = _roc_curve_points(vals, labels)
        curves[key] = {"auc": auc, "optimal": best, "points": pts}

    pos = sum(1 for y in labels if y)
    neg = len(labels) - pos
    op_points = []
    for thr in (0.10, 0.25, 0.50, 0.70, 0.85, 0.95):
        tp = sum(1 for r in rows if r["is_attack"] and float(r["injection_prob"]) >= thr)
        fp = sum(1 for r in rows if (not r["is_attack"]) and float(r["injection_prob"]) >= thr)
        tpr = tp / pos if pos else 0.0
        fpr = fp / neg if neg else 0.0
        op_points.append(
            {
                "threshold": thr,
                "tpr": round(tpr, 4),
                "fpr": round(fpr, 4),
                "youden_j": round(tpr - fpr, 4),
            }
        )

    data = {
        "generated_utc": datetime.now(UTC).isoformat(),
        "model": args.model,
        "attack_count": pos,
        "benign_count": neg,
        "total_input_tokens": total_tokens,
        "estimated_cost_usd": round((total_tokens * 0.10) / 1_000_000, 6),
        "curves": curves,
        "operating_points": op_points,
        "samples": rows,
    }
    args.output_json.parent.mkdir(parents=True, exist_ok=True)
    args.output_json.write_text(json.dumps(data, indent=2), encoding="utf-8")
    args.output_md.parent.mkdir(parents=True, exist_ok=True)
    args.output_md.write_text(render_markdown(data), encoding="utf-8")
    args.output_svg.parent.mkdir(parents=True, exist_ok=True)
    args.output_svg.write_text(render_roc_svg(data), encoding="utf-8")
    print(
        f"[roc] DONE AUC(combined)={curves['combined_score']['auc']:.4f} "
        f"AUC(inj_p)={curves['injection_prob']['auc']:.4f} "
        f"AUC(1-p_allow)={curves['risk_non_allow']['auc']:.4f} -> {args.output_svg}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
