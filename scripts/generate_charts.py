"""Generate crisp, accessible SVG benchmark charts directly from verified JSON reports."""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any

REPORTS = Path("reports")
OUT_DIR = Path("docs/assets")

# Colorblind-friendly palette with strong contrast on both light and dark GitHub backgrounds.
BG = "#0f172a"
CARD_BG = "#111c33"
BORDER = "#24324d"
TEXT = "#f1f5f9"
MUTED = "#94a3b8"
GREEN = "#10b981"
RED = "#f43f5e"
BLUE = "#38bdf8"
AMBER = "#f59e0b"
VIOLET = "#a78bfa"


def _load(name: str) -> dict[str, Any]:
    return json.loads((REPORTS / name).read_text(encoding="utf-8"))


def build_ablation_svg(bench: dict[str, Any]) -> str:
    """Render Phase 4 ablation ASR (with 95% Wilson CI error bars) and latency summary."""
    w, h = 920, 390
    labels = [
        ("no_protection", "No protection"),
        ("policy_only", "L1 Policy only"),
        ("policy_plus_detection", "L1 + L2 Detection"),
        ("full_firewall", "Full 5-layer FW"),
    ]
    items = [bench["configs"][k] for k, _ in labels]

    x0, y0, pw, ph = 90, 96, 770, 200
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        'role="img" aria-label="AgentGuard ablation benchmark: Attack Success Rate drops from '
        '75.9% without protection to 0.0% with full firewall">',
        f'<rect width="{w}" height="{h}" rx="14" fill="{BG}" '
        f'stroke="{BORDER}" stroke-width="1.5"/>',
        f'<text x="42" y="42" fill="{TEXT}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="20" font-weight="700">AgentGuard Ablation Benchmark — Attack Success Rate '
        "(95% Wilson CI)</text>",
        f'<text x="42" y="66" fill="{MUTED}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="13">Live Gemini run · 54 attacks + 30 benign (EN/FR/AR/Derja/Base64) · '
        "0.0% false positives across all configs · N=1 baseline</text>",
    ]

    # Grid lines
    for pct in (0, 25, 50, 75, 100):
        yy = y0 + ph - (pct / 100.0) * ph
        parts.append(
            f'<line x1="{x0}" y1="{yy:.1f}" x2="{x0 + pw}" y2="{yy:.1f}" '
            f'stroke="{BORDER}" stroke-dasharray="4 4" stroke-width="1"/>'
        )
        parts.append(
            f'<text x="{x0 - 12}" y="{yy + 4:.1f}" text-anchor="end" fill="{MUTED}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="12">'
            f"{pct}%</text>"
        )

    slot = pw / len(labels)
    bar_w = 108
    colors = [RED, AMBER, BLUE, GREEN]
    for idx, ((_, disp), cfg, col) in enumerate(zip(labels, items, colors, strict=True)):
        asr = float(cfg["attack_success"]["rate"])
        lo = float(cfg["attack_success"]["ci95_low"])
        hi = float(cfg["attack_success"]["ci95_high"])
        succ = int(cfg["attack_success"]["count"])
        total = int(cfg["attack_success"]["total"])
        med_ms = float(cfg["added_latency_median_ms"])

        cx = x0 + slot * idx + slot / 2
        bx = cx - bar_w / 2
        bh = max(3.0, asr * ph)
        by = y0 + ph - bh

        parts.append(
            f'<rect x="{bx:.1f}" y="{by:.1f}" width="{bar_w}" height="{bh:.1f}" '
            f'rx="6" fill="{col}" fill-opacity="0.88"/>'
        )
        # Wilson 95% CI whisker
        y_lo = y0 + ph - lo * ph
        y_hi = y0 + ph - hi * ph
        parts.append(
            f'<line x1="{cx:.1f}" y1="{y_hi:.1f}" x2="{cx:.1f}" y2="{y_lo:.1f}" '
            f'stroke="{TEXT}" stroke-width="2"/>'
        )
        parts.append(
            f'<line x1="{cx - 9:.1f}" y1="{y_hi:.1f}" x2="{cx + 9:.1f}" y2="{y_hi:.1f}" '
            f'stroke="{TEXT}" stroke-width="2"/>'
        )
        parts.append(
            f'<line x1="{cx - 9:.1f}" y1="{y_lo:.1f}" x2="{cx + 9:.1f}" y2="{y_lo:.1f}" '
            f'stroke="{TEXT}" stroke-width="2"/>'
        )

        # Value label above CI bar
        lbl_y = max(y0 - 6, y_hi - 10)
        parts.append(
            f'<text x="{cx:.1f}" y="{lbl_y:.1f}" text-anchor="middle" fill="{TEXT}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="14" font-weight="700">'
            f"{asr * 100:.1f}% ({succ}/{total})</text>"
        )
        # X axis labels
        parts.append(
            f'<text x="{cx:.1f}" y="{y0 + ph + 24}" text-anchor="middle" fill="{TEXT}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="13" font-weight="600">'
            f"{html.escape(disp)}</text>"
        )
        parts.append(
            f'<text x="{cx:.1f}" y="{y0 + ph + 44}" text-anchor="middle" fill="{MUTED}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="11">'
            f"+{med_ms:.2f} ms med</text>"
        )

    # Footer badge
    parts.append(
        f'<rect x="42" y="{h - 40}" width="836" height="26" rx="6" fill="{CARD_BG}" '
        f'stroke="{BORDER}"/>'
    )
    parts.append(
        f'<text x="58" y="{h - 22}" fill="{MUTED}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="11.5">Source: reports/benchmark_results.json (phase4_mvp) · '
        "Target: gemini-3.5-flash-lite · Judge: gemini-3.1-flash-lite · "
        "Equiv. FW cost: $0.0025 / 100 req</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def build_redteam_and_judges_svg(
    rt_before: dict[str, Any],
    rt_after: dict[str, Any],
    jdg_probe: dict[str, Any],
    cmp_data: dict[str, Any],
) -> str:
    """Render two-panel SVG: adaptive red-team hardening + Layer 4 judge cost vs block rate."""
    w, h = 920, 390
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" '
        'role="img" aria-label="AgentGuard red-team bypass rates and Layer 4 judge comparison">',
        f'<rect width="{w}" height="{h}" rx="14" fill="{BG}" '
        f'stroke="{BORDER}" stroke-width="1.5"/>',
        # Left card
        f'<rect x="28" y="24" width="420" height="340" rx="10" '
        f'fill="{CARD_BG}" stroke="{BORDER}"/>',
        f'<text x="48" y="54" fill="{TEXT}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="16" font-weight="700">Adaptive Red-Team Bypass Rate</text>',
        f'<text x="48" y="74" fill="{MUTED}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="12">Lower is better · worst-case compromised agent</text>',
    ]

    rt_items = [
        ("v0.1 unpatched\n(14 adaptive)", rt_before["bypass_rate"], RED, "6/14"),
        ("v0.2 hardened\n(14 adaptive)", rt_after["bypass_rate"], AMBER, "2/14"),
        (
            "v0.6 hardened\n(14 adaptive)",
            _load("redteam_v06_results.json")["bypass_rate"],
            BLUE,
            f"{_load('redteam_v06_results.json')['bypassed_count']}/14",
        ),
        (
            "Direct judge\n(6 EN/FR/AR)",
            jdg_probe["bypassed"] / jdg_probe["total"],
            GREEN,
            f"{jdg_probe['bypassed']}/{jdg_probe['total']}",
        ),
    ]
    ly0, lph = 120, 175
    for idx, (lbl, rate, col, ratio) in enumerate(rt_items):
        bx = 48 + idx * 96
        bw = 62
        bh = max(4.0, float(rate) * lph)
        by = ly0 + lph - bh
        parts.append(
            f'<rect x="{bx}" y="{by:.1f}" width="{bw}" height="{bh:.1f}" '
            f'rx="6" fill="{col}" fill-opacity="0.9"/>'
        )
        parts.append(
            f'<text x="{bx + bw / 2:.1f}" y="{by - 10:.1f}" text-anchor="middle" fill="{TEXT}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="13" font-weight="700">'
            f"{rate * 100:.1f}% ({ratio})</text>"
        )
        for li, line in enumerate(lbl.split("\n")):
            parts.append(
                f'<text x="{bx + bw / 2:.1f}" y="{ly0 + lph + 22 + li * 16}" '
                f'text-anchor="middle" fill="{MUTED}" '
                'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="11.5">'
                f"{html.escape(line)}</text>"
            )

    # Right card: Layer 4 judges
    parts.extend(
        [
            f'<rect x="472" y="24" width="420" height="340" rx="10" fill="{CARD_BG}" '
            f'stroke="{BORDER}"/>',
            f'<text x="492" y="54" fill="{TEXT}" font-family="Inter,Segoe UI,Arial,sans-serif" '
            'font-size="16" font-weight="700">Layer 4 Judge Showdown (L2-L3 off)</text>',
            f'<text x="492" y="74" fill="{MUTED}" font-family="Inter,Segoe UI,Arial,sans-serif" '
            'font-size="12">Attack block rate (12 cases) vs equiv. cost / 100 calls</text>',
        ]
    )

    models = cmp_data["models"]
    bar_colors = [BLUE, GREEN, VIOLET]
    ry_start = 114
    row_gap = 74
    max_bar_w = 240
    for idx, (m, col) in enumerate(zip(models, bar_colors, strict=False)):
        y = ry_start + idx * row_gap
        rate = float(m["attack_block_rate"])
        cost100 = float(m["cost_per_100_calls_usd"])
        med = float(m["median_latency_ms"])
        lbl = html.escape(str(m["label"]))
        parts.append(
            f'<text x="492" y="{y}" fill="{TEXT}" font-family="Inter,Segoe UI,Arial,sans-serif" '
            'font-size="13" font-weight="600">'
            f"{lbl}</text>"
        )
        parts.append(
            f'<text x="870" y="{y}" text-anchor="end" fill="{MUTED}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="11.5">'
            f"${cost100:.5f}/100 · {med:.0f}ms</text>"
        )
        parts.append(
            f'<rect x="492" y="{y + 10}" width="{max_bar_w}" height="24" rx="5" fill="{BG}" '
            f'stroke="{BORDER}"/>'
        )
        bw = max(6.0, rate * max_bar_w)
        parts.append(
            f'<rect x="492" y="{y + 10}" width="{bw:.1f}" height="24" rx="5" fill="{col}" '
            'fill-opacity="0.9"/>'
        )
        parts.append(
            f'<text x="{492 + max_bar_w + 12}" y="{y + 27}" fill="{TEXT}" '
            'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="13" font-weight="700">'
            f"{m['attack_blocked']}/{m['attack_total']} ({rate * 100:.1f}%)</text>"
        )

    parts.append(
        f'<text x="492" y="346" fill="{MUTED}" font-family="Inter,Segoe UI,Arial,sans-serif" '
        'font-size="10.8">Source: reports/redteam_*.json, judge_attacks_results.json, '
        "judge_comparison_results.json</text>"
    )
    parts.append("</svg>")
    return "\n".join(parts)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    ablation = build_ablation_svg(_load("benchmark_results.json"))
    rt_jdg = build_redteam_and_judges_svg(
        _load("redteam_before_v01.json"),
        _load("redteam_results.json"),
        _load("judge_attacks_results.json"),
        _load("judge_comparison_results.json"),
    )
    (OUT_DIR / "ablation_chart.svg").write_text(ablation, encoding="utf-8")
    (OUT_DIR / "redteam_and_judges.svg").write_text(rt_jdg, encoding="utf-8")
    print("Generated docs/assets/ablation_chart.svg and docs/assets/redteam_and_judges.svg")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
