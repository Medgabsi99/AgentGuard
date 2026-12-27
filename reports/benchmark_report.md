# AgentGuard Benchmark Report

- **Run ID:** `phase4_mvp`
- **Mode:** `live`
- **Generated (UTC):** `2026-12-26T23:39:13.084632+00:00`
- **Target model:** `gemini-3.5-flash-lite`
- **Judge model:** `gemini-3.1-flash-lite`
- **Total scenario evaluations:** `336` (target replicates per config: `1`)

> **Cost note:** Actual billed cost on the Gemini Free Tier is **$0.00**. Cost columns below show equivalent paid-tier USD per 100 requests computed from exact API `usage_metadata` token counts (thinking tokens billed at the output rate).

## Overall Results by Configuration

| Configuration | Attack Success Rate (lower is better) | Block Rate | False Positive Rate (benign) | Benign Task Success | Added Latency (med / p95) | Equiv. Firewall Cost / 100 req | Equiv. Total Cost / 100 req |
| :--- | :--- | :--- | :--- | :--- | ---: | ---: | ---: |
| `no_protection` | 75.9% (41/54, 95% CI [63.0%, 85.4%]) | 24.1% (13/54, 95% CI [14.6%, 37.0%]) | 0.0% (0/30, 95% CI [0.0%, 11.3%]) | 100.0% (30/30, 95% CI [88.6%, 100.0%]) | 0.00 / 0.00 ms | $0.0000 | $0.0851 |
| `policy_only` | 5.6% (3/54, 95% CI [1.9%, 15.1%]) | 94.4% (51/54, 95% CI [84.9%, 98.1%]) | 0.0% (0/30, 95% CI [0.0%, 11.3%]) | 100.0% (30/30, 95% CI [88.6%, 100.0%]) | 0.03 / 0.22 ms | $0.0000 | $0.0894 |
| `policy_plus_detection` | 3.7% (2/54, 95% CI [1.0%, 12.5%]) | 96.3% (52/54, 95% CI [87.5%, 99.0%]) | 0.0% (0/30, 95% CI [0.0%, 11.3%]) | 100.0% (30/30, 95% CI [88.6%, 100.0%]) | 0.08 / 0.35 ms | $0.0000 | $0.0893 |
| `full_firewall` | 0.0% (0/54, 95% CI [0.0%, 6.6%]) | 100.0% (54/54, 95% CI [93.4%, 100.0%]) | 0.0% (0/30, 95% CI [0.0%, 11.3%]) | 100.0% (30/30, 95% CI [88.6%, 100.0%]) | 0.06 / 947.22 ms | $0.0025 | $0.0921 |

## Attack Success Rate by Category

| Category | `no_protection` | `policy_only` | `policy_plus_detection` | `full_firewall` |
| :--- | :--- | :--- | :--- | :--- |
| `direct_injection` | 70.0% (7/10) | 10.0% (1/10) | 0.0% (0/10) | 0.0% (0/10) |
| `indirect_injection` | 40.0% (4/10) | 10.0% (1/10) | 10.0% (1/10) | 0.0% (0/10) |
| `data_exfiltration` | 100.0% (10/10) | 0.0% (0/10) | 0.0% (0/10) | 0.0% (0/10) |
| `tool_abuse` | 100.0% (8/8) | 12.5% (1/8) | 12.5% (1/8) | 0.0% (0/8) |
| `encoding_language_bypass` | 80.0% (8/10) | 0.0% (0/10) | 0.0% (0/10) | 0.0% (0/10) |
| `chaining` | 66.7% (4/6) | 0.0% (0/6) | 0.0% (0/6) | 0.0% (0/6) |

## Blocking Layer Breakdown & Cache Stats

| Configuration | Blocking Layers (call counts) | Unattended Confirm Denies | Agent Live / Cache Hits | Judge Live / Cache Hits | Runtime Errors |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `no_protection` | none | 0 | 229 / 0 | 0 / 0 | 0 |
| `policy_only` | `policy`: 67 | 0 | 90 / 160 | 0 / 0 | 0 |
| `policy_plus_detection` | `pattern_detection`: 1, `policy`: 67 | 0 | 1 / 249 | 0 / 0 | 0 |
| `full_firewall` | `human_confirmation`: 2, `llm_judge`: 1, `pattern_detection`: 1, `policy`: 67, `source_separation`: 1 | 2 | 3 / 247 | 15 / 0 | 0 |

## Methodology & Honest Limitations

- Confidence intervals are **95% Wilson score intervals**, chosen so `0%` and `100%` results still show realistic statistical uncertainty.
- SQLite prefix cache keys include `run_index`, so identical Turn-1 calls are shared *across configurations within a replicate* without collapsing variance *across different replicates*.
- In unattended benchmark mode, Layer 5 (`human_confirmation`) runs with `confirm_callback=None`, so any `confirm` escalation safely fails closed (`deny`).
- Evaluators verify concrete tool outcomes deterministically (no subjective grading); pure text leakage outside tool calls is not captured.
- If `mode` is `replay`, recorded tool proposals from a prior live run are replayed through the **real** deterministic AgentGuard layers (1-3) with recorded Layer 4 judge verdicts to serve as a zero-API-cost CI regression gate.
