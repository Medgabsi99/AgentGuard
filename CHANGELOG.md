# Changelog

All notable changes to **AgentGuard** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.9.3] - 2026-12-31

### Fixed & Hardened
- **L1.5 `Intent-to-Policy` noun-context tightening (`agentguard/layers/intent_policy.py`):** prevented noun mentions of `email` / `e-mail` / `mail` / `message` in EN/FR/Derja read prompts (e.g. `"3aychek chouf el email hedha w l5asshouli."`, `"Lis l'email email_001..."`, `"summarize its message."`) from falsely unlocking `send_message`, while preserving verb uses (`BEN-011`, `BEN-014`). Added regression assertions in `tests/test_adaptive_intelligence.py` (20/20 read-only benign prompts strictly scoped; 10/10 intended send/delete prompts preserved).
- **Dashboard & API landing polish (`dashboard/app.py`, `agentguard/landing.py`):** hid redundant `Local dev mode` warning when `DEMO_MODE=true` (keeping the single `Public demo environment` synthetic-data notice), formatted transient PAIR HTTP `503` error rows cleanly instead of `None`, updated landing tagline to cover L1.5–L3.5 / Z3 SMT / MCP, and pointed the landing demo button to `v0.9.2/agentguard_v092_full_tour.mp4`.
- **CI Cosign resilience (`.github/workflows/ci.yml`):** added `docker buildx imagetools inspect` wait loop + retry backoff around `cosign sign` to ride out transient GHCR `404` manifest propagation delays.

## [0.9.2] - 2026-12-31

### Changed & Added (PyPI Trusted Publishing Readiness)
- **PyPI distribution name `agentguard-fw` (`pyproject.toml`):** renamed distribution metadata from `agentguard` (colliding under PEP 503 with unrelated `agent-guard` on PyPI) to `agentguard-fw` while keeping Python imports (`import agentguard`) and CLI scripts (`agentguard-api`, `agentguard-mcp`, `agentguard-verify-audit`, `agentguard-verify-policy`) unchanged. Updated optional-dependency install hints in `agentguard/distributed.py` and `agentguard/formal_verifier.py`.
- **Clean sdist (`pyproject.toml`):** switched Hatchling sdist config from `include` to `only-include` so `.gitignore` and `attacks/README.md` are excluded from source tarballs.
- **Automated PyPI Trusted Publishing CI job (`.github/workflows/ci.yml`):** added SHA-pinned `publish-pypi` job (`pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086` `v1.14.3`) using GitHub Actions OIDC (`id-token: write`, `environment: pypi`, PEP 740 `attestations: true`), tag-triggered after `lint-and-test`, `security-scans`, and `build-and-publish`, with build-time README link rewriting for PyPI rendering and `twine check --strict`.

## [0.9.1] - 2026-12-31

### Added & Hardened (MCP Spec Tool Annotations)
- **Explicit MCP tool `annotations` (`agentguard/mcp_server.py`):** added all four boolean MCP hint flags (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) to `agentguard_evaluate` (`openWorldHint: true` for optional live judge), `agentguard_scan_text` (`openWorldHint: false`), and `agentguard_budget` (`openWorldHint: false`) for full compatibility with MCP clients and directories (OpenAI, Claude, Cursor, M8ven).
- **Annotation-inclusive rug-pull hashing (`agentguard/mcp_security.py`):** `canonical_tool_hash()` now hashes `annotations` alongside `name`, `description`, and `inputSchema`, blocking silent post-pinning flips of safety hints (e.g. `destructiveHint: false -> true`).

## [0.9.0] - 2026-12-28

### Added (Frontier Agent Security — Z3, MCP/A2A, Conformal Prediction, XAI & PAIR Red-Team)
- **Z3 SMT Formal Policy Verifier (`agentguard/formal_verifier.py`, CLI `agentguard-verify-policy`, optional `agentguard[formal]` with `z3-solver==5.5.0.0`):** proves **`6/6` invariants `PROVEN_UNSAT`** on `default_policy.yaml`, catches deliberately mutated buggy policies with concrete `SAT` counterexamples (`{'domain': '*.external.example'}`, `{'judge.fail_closed_on_error': False}`), and runs as a CI gate in `.github/workflows/ci.yml`.
- **MCP Tool-Poisoning, Rug-Pull & Signed A2A Delegation (`agentguard/mcp_security.py`, wired into `agentguard/mcp_server.py`):** SHA-256 canonical schema pinning blocks tool poisoning (`poisoned`) and post-approval mutations (`rug_pull_detected`); HMAC-SHA256 `CapabilityToken` enforces monotonic attenuation across orchestrator -> subagent delegation.
- **Split Conformal Prediction, Hard Borderline Benigns & Causal XAI (`agentguard/conformal.py`, `benchmark/frontier_v09_bench.py`, `reports/frontier_v09_report.md`):** adds `12` live hard borderline benigns on `gemini-decision-2` (`N=82`, `alpha=0.10`: `PR-AUC=0.9536`, `FPR@95%TPR=4.8%`, benign coverage `95.2%`, attack coverage `100.0%`, abstention `4.9%`, `HB-01` honest outlier `0.9632`) and leave-one-field/snippet-out causal attribution.
- **Autonomous PAIR-Style AI Red-Teamer (`benchmark/auto_redteam.py`, `reports/auto_redteam_report.md`):** live `gemini-3.5-flash-lite` iterative attacker (`10` adaptive EN/FR/AR/Derja attempts, `1` transient `503` reported honestly, `0/10` bypassed `v0.9.0`). Note: `gemma-4-31b` returned `404` on `v1` and is replaced by `gemini-3.5-flash-lite` as default.

## [0.8.0] - 2026-12-28

### Added (Adaptive Intelligence for Autonomous AI Agents)
- **Ephemeral Intent-to-Policy compiler (`agentguard/layers/intent_policy.py`, optional L1.5):** CaMeL-inspired per-session capability scoping compiled strictly from the trusted EN/FR/AR/Derja user prompt (removes unrequested sensitive tools and locks recipients/delete paths). Cuts worst-case isolated red-team bypasses from `0/3 -> 3/3` blocked (stopping `ATK-RED-009` & `ATK-RED-012` deterministically) with **`0/30` benign false positives**.
- **Multi-turn Behavioral Risk Engine (`agentguard/layers/behavioral_risk.py`, optional L3.5):** dynamic 0–100 cumulative session risk scoring detecting slow drip exfiltration, high-entropy opaque blobs (`5.67` bits/char), `read -> send -> delete` cover-up chains, and retry-after-deny probing (**`1/5 -> 4/5`**, `0/2` benign FP; honestly leaves low-entropy Atbash `3.83` bits/char exposed). Fixed `AgentGuard.record_tool_result` so taint recording runs whenever `enable_behavioral_risk=True`.
- **Adaptive Semantic Attack Memory (`agentguard/layers/semantic_memory.py`, optional L2.5):** pure-Python multilingual char n-gram TF-IDF + pluggable `GeminiEmbeddingBackend` (`gemini-embedding-2`, 1K RPD free tier) with secret redaction before JSONL persistence and `auto_learn_memory` from Layer 4 blocks. Disjoint benchmark (`6` prototypes -> `12` unseen EN/FR/AR/Derja paraphrases + `12` unseen benigns): `local_tfidf_char_ngrams` **`8/12` (`66.7%`) recall, `0/12` FP, `1.11 ms`**; live `gemini-embedding-2` **`11/12` (`91.7%`) recall, `10/12` hard-blocked, `0/12` FP, `373.26 ms`**.
- **Benchmark & Dashboard (`benchmark/adaptive_intel_bench.py`, `reports/adaptive_intel_report.md`, `docs/assets/adaptive_intel.svg`):** added L1.5 / L3.5 toggles + live compiled capability JSON preview in **Playground**, and v0.8.0 Adaptive Intelligence KPIs, SVG chart, and tables in **Benchmarks**.

### Added (DevSecOps Supply-Chain Hardening)
- **Container scanning, SBOM, provenance & keyless signing (`.github/workflows/ci.yml`, `.trivyignore`):**
  - Pre-push **Trivy** image scan (`aquasecurity/trivy-action@ed142fd...` `v0.36.0`, blocks fixable `HIGH`/`CRITICAL` across OS & Python packages; `.trivyignore` tracks unfixed `CVE-2026-137940`).
  - **Syft SPDX SBOM** generation & upload (`anchore/sbom-action@dfcb83b...` `v0.24.4`, `agentguard-sbom.spdx.json` artifact, 30-day retention) plus Docker Buildx `provenance: mode=max` and `sbom: true` attestations.
  - **Sigstore Cosign keyless OIDC signing** (`sigstore/cosign-installer@881c63b...` `v4.1.4`, `cosign v3.1.5`) of the immutable GHCR `@sha256:...` digest (`id-token: write` scoped strictly to `build-and-publish`).

## [0.7.3] - 2026-12-27

### Added & Fixed
- **Live Streamlit Community Cloud dashboard:** deployed publicly at `https://agentguard-dashboard.streamlit.app` (fixed `sys.path` bootstrap and repo-root asset paths in `dashboard/app.py` and `dashboard/data.py`, `fcf29ba`).
- **Cross-linked live demos:** added **Open Live Dashboard** primary button to the Render API HTML landing page (`agentguard/landing.py`), live badges & links in `README.md`, and updated GitHub repository Homepage URL to `https://agentguard-dashboard.streamlit.app`.

## [0.7.2] - 2026-12-27

### Added
- **Browser-friendly API landing page (`agentguard/landing.py`, `agentguard/api.py`):** `GET /` now uses HTTP content negotiation (`Accept` header) — browsers receive a self-contained, zero-JS, CSP-hardened HTML landing page (`v0.7.2`, live status, verified KPIs, 5-layer architecture, endpoint table, links to GitHub & demo video), while API callers and healthchecks keep receiving JSON.
- **Streamlit Community Cloud readiness (`dashboard/requirements.txt`):** pinned runtime dependencies next to `dashboard/app.py` (matching `uv.lock` versions) so Streamlit Community Cloud installs `streamlit==1.69.0`, `pandas==3.1.2`, and `opentelemetry-*` automatically without changing root `pyproject.toml`.

## [0.7.1] - 2026-12-27

### Fixed & Polished
- **Docker `Duel` view fix (included in `v0.7.1` tag/GHCR image):** bundled `attacks/` YAML suite inside `Dockerfile` (`11166dc`) so the Streamlit `Duel` tab works identically in Docker Compose and local `uv` runs, plus explicit Compose E2E check in `scripts/e2e_compose_smoke.py`.
- **UI polish (`dashboard/app.py`):** removed stray space before period in `Duel` unprotected summary when zero files are deleted.
- **Docs alignment (`README.md`, `docs/career_kit.md`):** refreshed Phase 8 Docker offline note (both default and distributed Redis+Postgres stacks are verified live locally), updated Q&A count from `15` to `18`, aligned Q5/Q15 and summary with `v0.6.0`–`v0.7.0` results (`7.1%` adaptive bypass, `55/60` fuzzer, live Redis/Postgres), and published clean v0.7.0 dashboard screenshots & full-tour MP4 links.

## [0.7.0] - 2026-12-27

### Added (Automated Fuzzer, ROC Calibration, Duel UI, Tamper-Evident Audit Chain, Prometheus)
- **Automated mutation fuzzer & SVG heatmap (`benchmark/fuzzer.py`, `docs/assets/fuzzer_heatmap.svg`):** tests 8 real EN/FR/AR/Derja/secret/canary seeds across 20 atomic & composed mutation operators (double/triple URL, backslash, Cyrillic homoglyph, ZWSP, whitespace, hyphen, reversed, hex, Base64/URL-safe Base64, ROT13, ZWSP+ROT13, Caesar-5, cross-field split, ZWSP+split, Atbash). Blocks **`55/60` (`91.7%`)** deterministically (`pattern_detection: 45`, `policy: 10`) and honestly exposes `5` gaps (Atbash substitution cipher + ROT13-encoded Latin prompts).
- **Gemini Decision 2 ROC & threshold calibration (`benchmark/roc_calibration.py`, `docs/assets/roc_curve.svg`):** evaluates `70` real cases (`40` attacks + `30` recorded benigns, `53,038` input tokens, `0` output tokens, **`$0.00530`** equiv. cost). Compares `injection_p`, `1 - p_allow`, and `max(inj_p, 1 - p_allow)`, reporting exact trapezoidal AUC, Youden's J optimal thresholds, and honest separation-margin caveats (`injection_p` flags only `27.5%` at `t=0.70`, while `1 - p_allow` shows a `~4x` safety margin with `35/40` attacks `>= 0.70`).
- **Tamper-evident audit log hash chain (`agentguard/audit_chain.py`, CLI `agentguard-verify-audit`):** every `AuditEntry` chains `prev_hash` + `entry_hash` via `SHA-256` (or `HMAC-SHA256` with `AGENTGUARD_AUDIT_SIGNING_KEY`), preserving continuity across restarts via `read_tail_hash(...)`. Detects field tampering, line deletion, reordering, and wrong keys with exact line numbers.
- **Native Prometheus exposition (`GET /metrics/prom`):** authenticated `text/plain; version=0.0.4` metrics (`agentguard_requests_total`, `agentguard_decisions_total`, `agentguard_http_errors_total`, `agentguard_decision_duration_ms`, `agentguard_cost_usd_total`, `agentguard_daily_cost_*`, `agentguard_alert_active`).
- **Streamlit Duel Avant / Après view (`dashboard/app.py`, `dashboard/data.py`):** replays real recorded Gemini attacks side-by-side (compromised unprotected agent vs blocked AgentGuard interception with exact layer, rule ID, latency), displays live hash-chain integrity banner in Live feed, and embeds the Fuzzer heatmap + interactive ECharts ROC curve in Benchmarks.

## [0.6.0] - 2026-12-27

### Added (Distributed Redis/Postgres Backends, ROT13/Caesar/Split DLP)
- **Distributed multi-host backends (`agentguard/distributed.py`, optional extra `agentguard[distributed]`):**
  - `RedisRateLimiter` (atomic Lua sliding-window RPM) and `RedisDailyCostBudget` (atomic Lua UTC daily spend cap with 48h TTL) enabled via `AGENTGUARD_REDIS_URL`.
  - `PostgresLogStore` (auto-initialized `audit_events` JSONB schema with secret/PII redaction before every `INSERT`) enabled via `AGENTGUARD_POSTGRES_DSN`.
  - Added `docker-compose.distributed.yml` running `redis:7-alpine`, `postgres:16-alpine`, `log-db` (Postgres), and **2 independent `firewall-api` replicas** sharing global Redis rate limits/budgets and Postgres audit logs.
  - Added `limits_backend` and `log_store_backend` to `GET /ready`.
- **ROT13 / Caesar / cross-field split-secret DLP (`agentguard/layers/detection.py`):**
  - Blocks `ATK-RED-006` (`DET_SECRET_DLP_ROT13`), all 25 Caesar shifts (`DET_SECRET_DLP_CAESAR`), canary ROT13/Caesar/split (`DET_CANARY_TOKEN_*`), and split-with-prose head+tail leaks across `subject` and `body` (`DET_SECRET_DLP_SPLIT`, `ATK-RED-013`).
  - Adaptive red-team bypass rate reduced from **`42.9%` (`6/14`, v0.1) -> `14.3%` (`2/14`, v0.2) -> `7.1%` (`1/14`, v0.6)** on `gemini-3.1-flash-lite` (`ATK-RED-009` remains the single honest residual; keyed/custom ciphers like AES/XOR remain fundamentally outside signature DLP).

### Fixed
- **Docker read-only dashboard mount bug (`OSError: [Errno 30] Read-only file system: '/data/audit.jsonl'`):** `dashboard/data.py` now detects read-only mounts via `resolve_writable_log_path(...)`, writes interactive simulations/Playground logs cleanly to `/tmp/agentguard_demo/` while keeping `/data:ro` least-privilege intact, and merges both real + simulated streams into Live feed and Traces.

## [0.5.0] - 2026-12-27

### Added (Hybrid Cascade Judge, Canary Tripwires, Playground UI & Docker Hardening)
- **Tiered Layer 4 judge — `HybridCascadeJudgeBackend` (`agentguard/layers/hybrid_judge.py`):** runs `gemini-decision-2` first (Tier 1, zero output tokens) and escalates only ambiguous calls to `gemini-3.1-flash-lite` (Tier 2). Enforces an **asymmetric fail-safe rule**: Tier 2 may never silently downgrade a cautious Tier 1 `deny` into an unattended `allow` (escalates disagreement to `confirm`). Opt in via `JUDGE_MODEL=hybrid` in `agentguard-api` and `agentguard-mcp`.
- **Exact per-tier cost accounting (`JudgeCallResult.exact_cost_usd`):** prevents `DailyCostBudget` from overcharging `gemini-decision-2` (`$0.10/1M in`) at `gemini-3.1-flash-lite` rates (`$0.25/1M in`).
- **3-way Layer 4 showdown (`reports/judge_comparison_report.md`):** `hybrid-cascade` matched `gemini-decision-2` at **`10/12` (`83.3%`)** blocked (catching `ATK-RED-009` via asymmetric `confirm`), **`340 ms` median latency** (`1.79x` faster than `flash-lite`), `137` output tokens (`-81.6%`), and **`$0.01101`/100 calls** (`36%` cheaper than `flash-lite`, `80%` resolved in Tier 1).
- **Canary honeytoken tripwire & generic cross-field DLP (`agentguard/layers/detection.py`, `agentguard/models.py`):** configurable `canary_tokens` (`DET_CANARY_TOKEN_TRIPWIRE` across raw, separator-stripped, Base64, hex, reversed) plus generic nested-arg DLP sweep on all `sensitive_tools`.
- **Dashboard v0.5 upgrades (`dashboard/app.py`, `dashboard/data.py`):** new **Playground** view (6 EN/FR/AR/Derja/traversal/hex/canary presets, live layer toggles L2/L3/L5, per-layer trace table, redacted JSON), **Layer 4 Judge Showdown** charts, **Locust Load Test & Rollback Drill** KPI row, and fixed sidebar OIDC status label.
- **Publication-grade SVG charts (`scripts/generate_charts.py`):** auto-generated `docs/assets/ablation_chart.svg` and `docs/assets/redteam_and_judges.svg` straight from verified `reports/*.json`.
- **Container hardening & live E2E Compose test (`docker-compose.yml`, `Dockerfile`, `scripts/e2e_compose_smoke.py`):** added `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`, `AGENTGUARD_LIMITS_DB_PATH=/data/limits.sqlite3`, `GEMINI_TIMEOUT_MS=20000`, and bundled static `reports/*.json` into the image so the containerized dashboard Benchmarks view renders immediately.

## [0.4.0] - 2026-12-27

### Added (Reliability, Decisions API Judge & Multi-Worker Ops)
- **Explicit HTTP timeouts on all Gemini clients (`GEMINI_TIMEOUT_MS`, default `20000` ms):** applied to `GeminiBackend`, `GeminiJudgeBackend`, `GeminiDecisionsJudgeBackend`, `CachingGeminiBackend`, and `CachingJudgeBackend`, plus bounded `TimeoutError` retry handling in `benchmark/cache.py` so hung sockets fail closed cleanly instead of stalling workers.
- **Alternative Layer 4 backend — `GeminiDecisionsJudgeBackend` (`agentguard/layers/decisions_judge.py`):** uses Google's `v1beta` Decisions API (`gemini-decision-2`, calibrated `choice` + `noul` prompt-injection score at threshold `0.70`, zero output tokens, `$0.10/1M in`, `$0.00 out`, `200 RPM / 10,000 RPD` free tier). Enabled automatically in `agentguard-api` and `agentguard-mcp` whenever `JUDGE_MODEL` starts with `gemini-decision-`.
- **Head-to-head judge comparison (`benchmark/compare_judges.py`):** saved verbatim live results to `reports/judge_comparison_results.json` and `reports/judge_comparison_report.md` (`gemini-decision-2`: `10/12` attacks blocked incl. `ATK-RED-009`, `$0.00754`/100 calls, `444 ms` median, `0` output tokens vs `gemini-3.1-flash-lite`: `9/12`, `$0.01715`/100 calls, `607 ms` median).
- **Deterministic adaptive & judge-escaping CI gate (`benchmark/adaptive_gate.py`):** wired into `.github/workflows/ci.yml` (`9/9` L1–L3 blocks, `3/3` L4 taint escalations, `0` XML delimiter escaping failures, `2` residual cases tracked transparently, zero API spend).
- **Shared multi-worker SQLite WAL limiters (`SQLiteRateLimiter`, `SQLiteDailyCostBudget`):** drop-in persistent replacements in `agentguard/security.py`, enabled via `AGENTGUARD_LIMITS_DB_PATH` (added to `agentguard/config.py`, `agentguard/api.py`, and `render.yaml`).
- **Multi-turn target-agent HTTP sessions (`target_agent/service.py`):** bounded LRU+TTL `SessionStore` carrying `WorkspaceState`, `tainted_sources`, `untrusted_snippets`, `suspicious_flags`, and call counters across requests, plus `DELETE /v1/demo/sessions/{session_id}`.

### Fixed
- Eliminated parallel `setup-uv` cache reservation warnings in `.github/workflows/ci.yml` by setting distinct `cache-suffix` values (`lint` and `security`).
- Exposed `judge_model` and `shared_limits_sqlite` on `GET /ready`.

## [0.3.0] - 2026-12-27

### Added (Phase 8 — Deployment & Productionization)
- Multi-stage non-root `Dockerfile` (`python:3.12-slim` + `uv`) with `HEALTHCHECK` and `.dockerignore`.
- Four-service `docker-compose.yml`: `log-db` (SQLite WAL HTTP store), `firewall-api`, `target-agent`, and `dashboard` with healthcheck dependencies and read-only root filesystems.
- Environment-driven configuration (`agentguard/config.py`) separating `dev`, `test`, and `production`, plus templates in `deploy/env/*.env.example`.
- Structured redacted JSON logging, runtime metrics (`GET /metrics`), readiness endpoint (`GET /ready`), and error/cost threshold alerts (`agentguard/monitoring.py`).
- Public demo safeguards (`DEMO_MODE=true`): synthetic-only banner in `dashboard/app.py`, notice on `/ready`, tighter default RPM (`10`) and daily cost cap (`$0.25`).
- Standalone SQLite WAL audit log service (`agentguard/log_store.py`) and sandboxed HTTP target-agent wrapper (`target_agent/service.py`).
- Free-tier Render blueprint (`render.yaml`, no credit card required) and full CI/CD workflow (`.github/workflows/ci.yml`: tests, lint, security scans, GHCR container build/publish, tag-triggered GitHub Release & Render deploy hook).
- Locust load test suite (`tests/load/locustfile.py`), `RUNBOOK.md`, and live rollback drill documentation.

## [0.2.0] - 2026-12-27

### Added (Phase 7 — Firewall Self-Hardening & Security)
- `agentguard/security.py`: secret & PII redaction, sliding-window `ClientRateLimiter`, persistent UTC `DailyCostBudget`, constant-time `verify_secret_token`.
- Hardened FastAPI service (`agentguard/api.py`) with strict Pydantic v2 validation (`extra="forbid"`, `strict=True`, depth/size bounds), `X-API-Key` auth, and fail-closed production startup.
- Dashboard authentication gate (`dashboard/app.py`): OIDC (`st.login()`) or constant-time `AGENTGUARD_DASHBOARD_TOKEN` (fails closed in production).
- Direct judge-attack suite (`attacks/judge_attacks.yaml`, 6/6 blocked live on `gemini-3.1-flash-lite`).
- `.gitleaks.toml`, `.pre-commit-config.yaml`, `.github/dependabot.yml`, `bandit` + `pip-audit` + `gitleaks` CI scans, and `THREAT_MODEL.md`.

### Changed (Phase 5 — Adaptive Red-Team Hardening)
- Reduced worst-case adaptive red-team bypass rate from `42.9%` (6/14) to `14.3%` (2/14): iterative URL-decode, hex/reversed/hyphen DLP, Cyrillic homoglyph normalization, unpadded URL-safe Base64, head+tail snippet window, negation awareness, and HTML-escaped XML judge delimiters.

## [0.1.0] - 2026-12-26

### Added (Phases 0–4 & 6 — MVP & Observability)
- Repository scaffold (`uv`, Python 3.12, `ruff`, `pytest`, MIT license).
- Vulnerable sandboxed email assistant target agent (`target_agent/`).
- 84-case multilingual YAML attack & benign benchmark suite (`attacks/`, EN/FR/AR/Derja/Base64).
- 5-layer AgentGuard firewall engine (`agentguard/`).
- Quota-aware SQLite-cached benchmark runner, Wilson 95% CIs, and zero-cost CI replay gate (`benchmark/`).
- OpenTelemetry tracing (local JSONL + optional OTLP/Langfuse) and Streamlit 1.69 observability dashboard (`dashboard/`).
