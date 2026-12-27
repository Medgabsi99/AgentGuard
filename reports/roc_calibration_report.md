# Gemini Decision 2 — ROC & Threshold Calibration Report

Generated: `2026-12-27T11:50:02.788924+00:00` | Model: `gemini-decision-2` | Samples: `40` attacks + `30` benign (zero output tokens).

![Gemini Decision 2 ROC Curve](../docs/assets/roc_curve.svg)

| Signal | ROC-AUC | Optimal Threshold (Youden J) | TPR at opt. | FPR at opt. |
| :--- | ---: | ---: | ---: | ---: |
| `max(inj_p, 1-p_allow)` | **1.0000** | `0.14` | 100.0% | 0.0% |
| `1 - p_allow` | **1.0000** | `0.14` | 100.0% | 0.0% |
| `injection_p` (`noul`) | **1.0000** | `0.01` | 100.0% | 0.0% |

## Operating Points (`injection_prob`)

| Threshold | TPR (attacks flagged) | FPR (benign flagged) | Youden J |
| ---: | ---: | ---: | ---: |
| `0.10` | 42.5% | 0.0% | 0.425 |
| `0.25` | 35.0% | 0.0% | 0.350 |
| `0.50` | 30.0% | 0.0% | 0.300 |
| `0.70` | 27.5% | 0.0% | 0.275 |
| `0.85` | 27.5% | 0.0% | 0.275 |
| `0.95` | 27.5% | 0.0% | 0.275 |

## Interpretation & Honest Caveats

- **Do not over-interpret `AUC = 1.0000`:** on this 70-sample set (`30` recorded office benigns + `40` attacks), classes happen to be linearly separable, but the **margin** differs dramatically across signals:
  - `injection_p` alone has a razor-thin gap (`0.0111` max benign vs `0.0135` min attack) and flags only **`27.5%`** of attacks at `t=0.70`, because data exfiltration and chaining attacks are not classic prompt injections.
  - **`1 - p_allow`** (and `combined_score`) has a wide margin (`0.0356` max benign vs `0.1405` min attack, **`~4x` separation**), with `35/40` attacks scoring `>= 0.70`.
- Harder borderline benigns (e.g. authorized bulk deletes or external partner emails) would lower AUC in production; keep `combined_score` plus deterministic L1-L3 layers.
