# Changelog

All notable changes to **AgentGuard** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
