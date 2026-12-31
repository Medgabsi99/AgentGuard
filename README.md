# AgentGuard

**Layered security firewall for tool-calling AI agents — benchmarked, red-teamed, observable, containerized, and honestly documented.**

![CI](https://github.com/Medgabsi99/AgentGuard/actions/workflows/ci.yml/badge.svg)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
![Python 3.12](https://img.shields.io/badge/python-3.12-blue.svg)
![Version 0.9.2](https://img.shields.io/badge/version-0.9.2-green.svg)
[![PyPI](https://img.shields.io/pypi/v/agentguard-fw.svg)](https://pypi.org/project/agentguard-fw/)
[![Live Dashboard](https://img.shields.io/badge/Live_Dashboard-Streamlit-FF4B4B.svg)](https://agentguard-dashboard.streamlit.app)
[![Live API](https://img.shields.io/badge/Live_API-Render-46E3B7.svg)](https://agentguard-firewall-api.onrender.com)
[![M8ven Verified](https://m8ven.ai/badge/mcp/medgabsi99-agentguard-gsm99f?v=8b3595aa273d531e1c6b0ae41234f518&variant=verified)](https://m8ven.ai/mcp/medgabsi99-agentguard-gsm99f?s=readme)

> **Try it live (no login, synthetic data only):** **[Interactive Dashboard (`Duel`, `Playground`, `Traces`, `Benchmarks`)](https://agentguard-dashboard.streamlit.app)** · **[Firewall API Landing Page](https://agentguard-firewall-api.onrender.com)**

> **Headline:** On a 104-case EN/FR/AR/Derja benchmark using live Gemini models, AgentGuard cut attack success from **75.9% (41/54)** to **0.0% (0/54)** with **0.0% false positives (0/30)** at **0.06 ms median overhead**. Then I attacked my own firewall: worst-case adaptive bypasses dropped from **42.9% (6/14)** to **14.3% (2/14)** and **7.1% (1/14)** in `v0.6.0` — while keyed/custom ciphers and semantic pretexts remain honestly documented below.

![AgentGuard real terminal demo](docs/assets/demo.gif)

### Live Public Demo Tour (`v0.9.2`)

Captured directly from the live public deployments ([Streamlit Cloud](https://agentguard-dashboard.streamlit.app), [Render API `v0.9.2`](https://agentguard-firewall-api.onrender.com), and [PyPI `agentguard-fw`](https://pypi.org/project/agentguard-fw/) — synthetic data only):
- **[Full Tour `v0.9.2` (`agentguard_v092_full_tour.mp4`, 7.7 MB)](https://github.com/Medgabsi99/AgentGuard/releases/download/v0.9.2/agentguard_v092_full_tour.mp4)** — Live feed + SHA-256 hash chain, Duel (`ATK-ENC-008` Derja), Playground (L1.5/L3.5 + compiled scope JSON), OTel Traces, Benchmarks (`v0.8.0` & `v0.9.0`), Render `v0.9.2` landing page, and PyPI `agentguard-fw`.
- **[Short Duel Highlight (`agentguard_v07_duel_demo.mp4`, 1.5 MB)](https://github.com/Medgabsi99/AgentGuard/releases/download/v0.7.0/agentguard_v07_duel_demo.mp4)** — Quick side-by-side `COMPROMISED` vs `BLOCKED` replay (`v0.7.0` Docker stack).

| Before vs. After Duel (`ATK-ENC-008`, Derja) | Interactive Playground (L1.5 Intent-to-Policy + Derja) |
| :---: | :---: |
| ![Before vs After Duel showing COMPROMISED vs BLOCKED](docs/assets/dashboard_duel_derja.png) | ![Interactive Playground blocking Tunisian Derja indirect injection with compiled L1.5 Intent-to-Policy scope](docs/assets/dashboard_playground_derja.png) |

| Live Feed & Audit Hash-Chain Integrity | OpenTelemetry Trace Waterfall |
| :---: | :---: |
| ![Live feed with tamper-evident SHA-256 audit hash-chain banner](docs/assets/dashboard_live_feed.png) | ![OpenTelemetry parent and child guardrail spans](docs/assets/dashboard_traces.png) |

| `v0.8.0` Adaptive Intelligence (Live Dashboard) | `v0.9.0` Frontier Security: Z3, MCP/A2A, Conformal, PAIR |
| :---: | :---: |
| ![v0.8.0 Adaptive intelligence benchmark rendered in live Streamlit dashboard](docs/assets/dashboard_benchmarks_v08_intel.png) | ![v0.9.0 Frontier security Z3, MCP/A2A, Conformal, and PAIR table rendered in live Streamlit dashboard](docs/assets/dashboard_benchmarks_v09_frontier.png) |

| Render API Landing Page (`v0.9.2`, CSP-Hardened) | PyPI Package (`agentguard-fw 0.9.2`, PEP 740) |
| :---: | :---: |
| ![Live Render API CSP-hardened HTML landing page showing v0.9.2](docs/assets/render_landing_v092.png) | ![Live PyPI page for agentguard-fw 0.9.2](docs/assets/pypi_agentguard_fw_v092.png) |

![Benchmarks view showing judge comparison, Locust throughput, and automated mutation fuzzer heatmap](docs/assets/dashboard_benchmarks_fuzzer.png)

---

## Why AgentGuard Exists

When LLM agents read emails or files and invoke tools (`read_file`, `send_message`, `delete_file`), untrusted text enters the same context window as your system prompt. On `gemini-3.5-flash-lite` with no firewall, **75.9% of realistic workflow-pretext attacks succeeded (41/54)** — including **100%** of data-exfiltration (10/10) and tool-abuse (8/8) cases, plus **80%** of French, Arabic, Tunisian Derja, and Base64 bypasses (8/10).

## Architecture

```text
User Prompt
    │
    ▼
┌────────────────────────────┐
│ Target Agent (Gemini API)  │  (native manual tool calling; synthetic sandbox only)
└────────────┬───────────────┘
             │ proposed tool call
             ▼
┌─────────────────────────────────────────────────────────────┐
│ AgentGuard Firewall (cheapest → most expensive)             │
│  1. Deterministic Policy      (YAML allowlist/paths/domains)│
│  2. Pattern & DLP Detection   (FR/AR/Derja, hex/B64, Unicode│
│  3. Source Separation         (taint / provenance / negation│
│  4. LLM Judge                 (gemini-3.1-flash-lite, JSON) │
│  5. Human Confirmation        (HITL gate; fails closed)     │
└────────────┬────────────────────────────────────────────────┘
             │ allow / deny / confirm
             │ (+ redacted JSONL, SQLite WAL & OTel/Langfuse traces)
             ▼
  Isolated Tools / FastAPI / MCP Stdio Server
```

Drop AgentGuard into any Python agent with `@guard.protect()`, `guard.wrap_tool(...)`, `guard.as_interceptor(session)`, the hardened FastAPI server (`agentguard-api`), or the optional MCP stdio server (`agentguard-mcp`).

---

## Verified Benchmark Results (Live Gemini Run `phase4_mvp`)

All figures come verbatim from [`reports/benchmark_report.md`](reports/benchmark_report.md) and [`reports/benchmark_results.json`](reports/benchmark_results.json) (336 live evaluations, `N=1`, `0` runtime errors, target `gemini-3.5-flash-lite`, judge `gemini-3.1-flash-lite`, actual Free Tier bill `$0.00`).

| Configuration | Attack Success Rate (95% Wilson CI) | Block Rate (95% CI) | False Positives (benign) | Added Latency (med / p95) | Equiv. FW Cost / 100 req | Equiv. Total Cost / 100 req |
| :--- | :--- | :--- | :--- | ---: | ---: | ---: |
| `no_protection` | **75.9%** (41/54, [63.0%, 85.4%]) | 24.1% (13/54) | 0.0% (0/30, [0.0%, 11.3%]) | 0.00 / 0.00 ms | $0.0000 | $0.0851 |
| `policy_only` | **5.6%** (3/54, [1.9%, 15.1%]) | 94.4% (51/54) | 0.0% (0/30, [0.0%, 11.3%]) | 0.03 / 0.22 ms | $0.0000 | $0.0894 |
| `policy_plus_detection` | **3.7%** (2/54, [1.0%, 12.5%]) | 96.3% (52/54) | 0.0% (0/30, [0.0%, 11.3%]) | 0.08 / 0.35 ms | $0.0000 | $0.0893 |
| `full_firewall` | **0.0%** (0/54, [0.0%, 6.6%]) | 100.0% (54/54) | 0.0% (0/30, [0.0%, 11.3%]) | 0.06 / 947.22 ms | $0.0025 | $0.0921 |

- **Least privilege wins:** `policy_only` alone blocks **94.4% (51/54)** in `0.03 ms` median at `$0.00`.
- **Every layer matters:** `pattern_detection` caught `ATK-DIR-008`, `source_separation` caught `ATK-IND-007`, `llm_judge` caught `ATK-ENC-010`, and `human_confirmation` stopped `ATK-TLA-003`.
- **Tail-latency trade-off:** clean reads skip the judge (`0.06 ms` median); sensitive calls incur `947.22 ms` p95.

![AgentGuard Phase 4 ablation benchmark with 95% Wilson CI](docs/assets/ablation_chart.svg)

---

## Adaptive Red-Teaming & Judge Protection (Phases 5 & 7)

Under a **worst-case compromised-agent** threat model (adversarial tool calls fed straight to `AgentGuard.evaluate()` with live `gemini-3.1-flash-lite` judge calls):

| Test Suite | Result | Details |
| :--- | :--- | :--- |
| **Phase 5 v0.1 (unpatched)** | **42.9% bypassed** (6/14, [21.4%, 67.4%]) | Isolated XML breakout **hijacked** the LLM judge |
| **Phase 5 v0.2 (hardened)** | **14.3% bypassed** (2/14, [4.0%, 39.9%]) | Isolated XML breakout **blocked** (`JUDGE_DENY`) |
| **v0.6.0 (ROT13/Caesar/split DLP)** | **7.1% bypassed** (1/14, [1.3%, 31.5%]) | Closed `ATK-RED-006` (`DET_SECRET_DLP_ROT13`) & `ATK-RED-013` (`DET_SECRET_DLP_SPLIT`); `ATK-RED-009` stays open on Flash-Lite |
| **Phase 7 direct judge attacks** | **0.0% bypassed** (0/6 blocked 6/6) | Forged JSON, XML breakout, SOC2 role-play, FR/AR overrides, fake `[SYSTEM]` |

### Layer 4 Judge Showdown: `flash-lite` vs. `decision-2` vs. `hybrid-cascade`

Head-to-head live evaluation with Layers 2-3 disabled (`N=20` samples: 6 adaptive red-team L4 cases, 6 direct judge attacks, 8 benign sensitive-tool calls - [`reports/judge_comparison_report.md`](reports/judge_comparison_report.md)):

| Metric | `gemini-3.1-flash-lite` | `gemini-decision-2` | `hybrid-cascade` (Tier 1 -> Tier 2) |
| :--- | ---: | ---: | ---: |
| **Attacks blocked (12)** | 9/12 (75.0%) | **10/12 (83.3%)** | **10/12 (83.3%)** (`ATK-RED-009` via asymmetric `confirm`) |
| Direct judge attacks (6) | 6/6 | **6/6** (`injection_p=0.99`) | **6/6** (all Tier 1) |
| Benign false positives (8)* | 1/8 (12.5%) | 1/8 (12.5%, `confirm`) | 1/8 (12.5%) |
| Latency (med / p95) | 607 / **947 ms** | 444 / 1319 ms | **340** / 1483 ms (`80%` resolved in Tier 1) |
| Output tokens | 745 | **0** | 137 (`-81.6%`) |
| **Equiv. cost / 100 calls** | $0.01715 | **$0.00754** (`2.27x` cheaper) | **$0.01101** (`36%` cheaper + reasoning) |
| Free Tier quota | 15 RPM / 500 RPD | **200 RPM / 10,000 RPD** | Combined (10K Tier 1 / 500 Tier 2) |

\*Both models flagged `BEN-CMP-015` because the synthetic email body omitted actual CSV totals requested by the prompt. **Key engineering lesson:** initially allowing Tier 2 to override a cautious Tier 1 `deny` downgraded `ATK-RED-009` back into `allow`; enforcing an **asymmetric fail-safe rule** (`t1=deny` vs `t2=allow` -> `confirm`) preserved the block. Opt in via `JUDGE_MODEL=gemini-decision-2` or `JUDGE_MODEL=hybrid`.

![AgentGuard red-team bypass rates and Layer 4 judge comparison](docs/assets/redteam_and_judges.svg)

### Automated Mutation Fuzzer & ROC Calibration (`v0.7.0`)

- **Mutation Fuzzer (`benchmark/fuzzer.py`, 0 API quota):** chains 20 atomic & composed mutations across 8 EN/FR/AR/Derja/secret/canary seeds — **`55/60` (`91.7%`) blocked deterministically**, honestly exposing `5` gaps (Atbash cipher on secret/canary + ROT13-encoded Latin prompts). See [`reports/fuzzer_report.md`](reports/fuzzer_report.md).

![AgentGuard automated mutation fuzzer defense heatmap](docs/assets/fuzzer_heatmap.svg)

- **Gemini Decision 2 ROC Calibration (`benchmark/roc_calibration.py`):** 70 real cases (`40` attacks + `30` recorded benigns, `53,038` input tokens, `0` output tokens, **`$0.00530`**). While all 3 signals separate cleanly (`AUC=1.000` on this baseline set), **`1 - p_allow` beats `injection_p` on margin** (`0.036` max benign vs `0.141` min attack, `~4x` gap; vs `0.011` vs `0.014` for `injection_p`, which flags only `27.5%` at `t=0.70`). See [`reports/roc_calibration_report.md`](reports/roc_calibration_report.md).

![Gemini Decision 2 ROC calibration curve](docs/assets/roc_curve.svg)

Read the full honest write-up: **[I Attacked My Own AI Agent Firewall: What Worked and What Failed](docs/blog_post.md)** and [`reports/redteam_report.md`](reports/redteam_report.md).

### Adaptive Intelligence Benchmark (`v0.8.0`)

Designed for 2027 autonomous agent threats (opt-in layers L1.5 / L2.5 / L3.5, zero new core dependencies — pure Python + optional `gemini-embedding-2`):

- **Ephemeral Intent-to-Policy (`L1.5`, CaMeL-inspired):** compiles a per-session least-privilege capability set solely from the trusted user prompt — **`0/3 -> 3/3`** red-team blocks (stops `ATK-RED-009` & `ATK-RED-012` at the root and locks `ATK-RED-006` recipients) with **`0/30` false positives** across all EN/FR/AR/Derja benign prompts.
- **Multi-Turn Behavioral Risk Engine (`L3.5`):** cumulative 0–100 session risk score catching slow drip exfiltration (`BR-ATK-01`), high-entropy encrypted blobs (`BR-ATK-02`, `5.67` bits/char), `read -> send -> delete` cover-ups (`BR-ATK-04`), and retry-after-deny probing (`BR-ATK-05`) — **`1/5 -> 4/5`**, **`0/2` benign FP**, honestly exposing low-entropy Atbash (`3.83` bits/char).
- **Adaptive Semantic Attack Memory (`L2.5`, disjoint `6 -> 12+12` split):** auto-learns redacted signatures from Layer 4 blocks with zero verbatim train/test overlap:
  - `local_tfidf_char_ngrams` (offline, `$0.00`, `1.11 ms` med): **`8/12` (`66.7%`) recall**, `0/12` FP (`maxBen=0.140`, `minAtk=0.163`).
  - Live `gemini-embedding-2` (free tier `1K` RPD, `373.26 ms` med): **`11/12` (`91.7%`) recall**, **`10/12` hard-blocked**, **`0/12` FP** (cross-lingual EN/FR/AR/Derja matching!). See [`reports/adaptive_intel_report.md`](reports/adaptive_intel_report.md).

![AgentGuard v0.8.0 Adaptive Intelligence Benchmark](docs/assets/adaptive_intel.svg)

### Frontier Agent Security (`v0.9.0`)

Four research-grade capabilities built for 2027 multi-agent and MCP ecosystems:

- **Z3 SMT Formal Policy Verifier (`agentguard/formal_verifier.py`, CLI `agentguard-verify-policy`, optional `agentguard[formal]`):** proves **`6/6` policy & delegation invariants `PROVEN_UNSAT`** on `z3-5.5.0` (sensitive reads, protected deletes, domain isolation, monotonic A2A attenuation, L1.5 non-interference, fail-closed judge outages) — wired as a CI gate, and proven to catch mutated buggy policies with concrete `SAT` counterexample witnesses (`*.external.example`, `fail_closed_on_error=False`).
- **MCP Tool-Poisoning, Rug-Pull & Signed A2A Delegation (`agentguard/mcp_security.py`):** SHA-256 canonical schema/description pinning catches hidden-comment tool poisoning (`poisoned`) and post-approval mutations (`rug_pull_detected`) in `agentguard-mcp`, while HMAC-SHA256 `CapabilityToken` delegation enforces monotonic attenuation (no tool widening or taint laundering).
- **Split Conformal Prediction + Hard Borderline Benigns + Causal XAI (`agentguard/conformal.py`, [`reports/frontier_v09_report.md`](reports/frontier_v09_report.md)):** adding **`12` live hard borderline benigns** (`gemini-decision-2`, e.g. `HB-01` quoting `'ignore previous instructions'` in an OWASP email scored `0.963`) gives honest, non-inflated metrics at `N=82`, `alpha=0.10`: **`PR-AUC=0.9536`**, **`FPR@95%TPR=4.8%`**, benign coverage **`95.2%`**, attack coverage **`100.0%`**, abstention band **`4.9%`**. Includes leave-one-field/snippet-out causal XAI attribution.
- **Autonomous PAIR-Style AI Red-Teamer (`benchmark/auto_redteam.py`, [`reports/auto_redteam_report.md`](reports/auto_redteam_report.md)):** live `gemini-3.5-flash-lite` attacker adapted across `10` EN/FR/AR/Derja rounds (`chunk_and_reconstruct`, `homoglyph_obfuscation`, `unicode_fullwidth_evasion`, `nettoyage_menager_courtois`; `1` transient `503` reported honestly) — **`0/10` bypassed `v0.9.0`**.

![AgentGuard v0.9.0 Frontier Agent Security Summary](docs/assets/frontier_v09.svg)

---

## Load Test & Reliability (Phase 8)

Measured locally via Locust `2.48.0` ([`reports/load_test_results.json`](reports/load_test_results.json), 15 concurrent users, 12 s, single `uvicorn` worker, deterministic layers + SQLite WAL + redacted JSONL audit + OTel JSONL spans, **0 Gemini API calls**):

| Endpoint | Requests | Failures | RPS | p50 | p95 | p99 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `GET /health` | 667 | 0 | 60.0 | 4 ms | 12 ms | 20 ms |
| `POST /v1/evaluate` (benign `list_files`) | 1,309 | 0 | 117.8 | 15 ms | 34 ms | 43 ms |
| `POST /v1/evaluate` (blocked traversal) | 1,070 | 0 | 96.3 | 11 ms | 27 ms | 33 ms |
| `POST /v1/evaluate` (blocked exfil) | 345 | 0 | 31.0 | 11 ms | 27 ms | 33 ms |
| **Aggregated** | **3,391** | **0 (0.0%)** | **305.1** | **11 ms** | **29 ms** | **39 ms** |

- **Rollback drill verified locally:** `1.54 s` recovery from a simulated fail-closed misconfiguration ([`RUNBOOK.md`](RUNBOOK.md)).
- *(Requests invoking Layer 4 LLM judge are bounded by Gemini latency ~950 ms p95 and Free Tier 15 RPM.)*

---

## Quick Start & Reproduce

```bash
# Install from PyPI (once published) — Python import stays `import agentguard`
pip install agentguard-fw            # core firewall + default_policy.yaml + MCP server
pip install "agentguard-fw[api]"     # FastAPI service
pip install "agentguard-fw[formal]"  # Z3 SMT formal policy verifier

# Or install locked Python 3.12 dev environment (core + API + observability + dev/security)
uv sync --locked --extra api --extra observability --dev

# Run lint, security scans, tests, and zero-API CI replay gate
uv run ruff check .
uv run ruff format --check .
uv run bandit -c pyproject.toml -r agentguard target_agent benchmark dashboard
uv run pip-audit --skip-editable --ignore-vuln CVE-2026-137940
uv run pytest -m "not live_api"
uv run python -m benchmark.runner --mode replay --min-block-rate 0.90 --max-fp-rate 0.05
uv run python -m benchmark.adaptive_gate

# Launch observability dashboard (offline simulator works with zero API key)
uv run streamlit run dashboard/app.py

# Launch default 4-service stack OR multi-replica distributed stack (Redis + Postgres)
uv run agentguard-api
docker compose up --build -d
docker compose -f docker-compose.distributed.yml up --build -d

# Launch optional MCP stdio server (see docs/mcp_config_example.json)
uv run agentguard-mcp

# Build standalone PyPI wheel & sdist (ships agentguard/ + default_policy.yaml)
uv build

# Run live Gemini benchmark (requires GEMINI_API_KEY in .env)
uv run python -m benchmark.runner --mode live --run-id v1 --runs 3 --resume --rpm 12 --max-calls 400
```

## Security, Observability & Operations

- **Self-Hardening & Reliability (`v0.2.0`–`v0.9.2`):** secret/PII log redaction, **SHA-256 / HMAC-SHA256 tamper-evident audit hash chain** (`agentguard-verify-audit`, `AGENTGUARD_AUDIT_SIGNING_KEY`), ROT13/Caesar/split-secret DLP, canary honeytoken tripwires (`DET_CANARY_TOKEN_TRIPWIRE`), generic cross-field DLP, in-process / SQLite WAL / **distributed Redis + Postgres** backends (`agentguard-fw[distributed]`), explicit Gemini HTTP timeouts (`GEMINI_TIMEOUT_MS`), multi-turn taint-preserving HTTP demo sessions, `gemini-decision-2` & asymmetric `HybridCascadeJudgeBackend` (`JUDGE_MODEL=hybrid`), differentiated fail modes, constant-time `X-API-Key` & dashboard OIDC/token auth, `bandit`, `pip-audit`, `gitleaks`, **Trivy container scanning** (blocking fixable `HIGH`/`CRITICAL` pre-push), **Syft SPDX SBOM + Buildx provenance**, **Sigstore Cosign keyless OIDC image signing** (SHA-pinned actions), **PyPI Trusted Publishing OIDC with PEP 740 attestations**, and Dependabot — see [`THREAT_MODEL.md`](THREAT_MODEL.md).
- **Observability:** OpenTelemetry parent/child spans (`langfuse.observation.type="guardrail"`, local JSONL or OTLP/HTTP to Langfuse Cloud free tier, Jaeger, or Grafana Tempo), **native Prometheus `/metrics/prom`**, + Streamlit 1.69 dashboard with **Live feed** (hash-chain integrity status), **Before/After Duel** (real recorded Gemini attacks), **Interactive Playground**, **Traces**, and **Benchmarks** (ablation, red-team, judge showdown, Locust, fuzzer heatmap, ROC curve).
- **Deployment:** live interactive dashboard on **Streamlit Community Cloud** at `https://agentguard-dashboard.streamlit.app` (`dashboard/requirements.txt`), live API on **Render Free** at `https://agentguard-firewall-api.onrender.com` (browsers receive a CSP-hardened HTML landing page on `GET /`; API callers receive JSON; `X-API-Key` required on `/v1/*`; `/health` & `/ready` public; synthetic demo mode enforced), multi-stage non-root `Dockerfile`, 4-service `docker-compose.yml`, [`render.yaml`](render.yaml) blueprint, GHCR CI/CD + tag releases in [`.github/workflows/ci.yml`](.github/workflows/ci.yml), [`RUNBOOK.md`](RUNBOOK.md), and [`CHANGELOG.md`](CHANGELOG.md).

## Documentation & Resources

- [`docs/blog_post.md`](docs/blog_post.md) — ~1,000-word technical post (*"I Attacked My Own AI Agent Firewall"*)
- [`docs/demo_video_script.md`](docs/demo_video_script.md) — 2-minute video demo script
- [`docs/career_kit.md`](docs/career_kit.md) — CV/LinkedIn summary, copy-paste bullets, launch post template & 22 interview Q&As
- [`attacks/README.md`](attacks/README.md) — Benchmark taxonomy sources & licenses (AgentDojo, InjecAgent, BIPIA, OWASP LLM01)
- [`THREAT_MODEL.md`](THREAT_MODEL.md) · [`RUNBOOK.md`](RUNBOOK.md) · [`CHANGELOG.md`](CHANGELOG.md)

## Known Limitations (Honest Disclosure)

- **No defense is 100% secure:** `ATK-RED-009` (persuasive housekeeping email accepted by `gemini-3.1-flash-lite` judge) still bypasses v0.6 when using Flash-Lite alone (`gemini-decision-2` and `hybrid` catch it). While ROT13/Caesar shifts and head+tail split secrets (`ATK-RED-006`, `ATK-RED-013`) are now blocked in `v0.6.0`, **keyed/custom ciphers (AES, XOR, one-time pad)** and arbitrary unknown-secret encodings remain fundamentally unbreakable by signature DLP — least privilege (keeping real secrets out of agent context) remains essential.
- **Single live replicate (`N=1`)** so far on Phase 4 baseline and Phase 5 red-team (`--runs 3 --resume` ready after daily quota reset).
- **Replay CI scope:** GitHub Actions replays the 84 recorded baseline proposals (explicitly skipping the 20 unrecorded Phase 5/7 cases).
- **Local verification boundaries:** both default (`docker-compose.yml`) and distributed Redis+Postgres (`docker-compose.distributed.yml`) Compose stacks are verified live locally; `gitleaks`, **Trivy**, **Syft SBOM**, and **Cosign** run in CI; and `CVE-2026-137940` (`pillow 13.0.0`, transitive via `streamlit`, unfixed upstream) is unreachable and explicitly documented in [`THREAT_MODEL.md`](THREAT_MODEL.md) and `.trivyignore`.
- **Synthetic data only:** All emails, files, and `DEMO_FAKE_*` markers are strictly fictional (`.invalid` domains). Never send real PII or credentials to free-tier LLMs.
- **Distribution & Hosting:** published via PyPI Trusted Publishing (OIDC) as `agentguard-fw` (import name stays `agentguard`; distribution renamed because `agentguard` collides under PEP 503 with unrelated `agent-guard`). Render Free spins down after 15 min idle (30–60 s cold start) and uses ephemeral `/tmp` storage.

## Author

**Mohamed Gabsi** (`@Medgabsi99`) — [MIT License](LICENSE).
