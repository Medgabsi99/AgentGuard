# Changelog

All notable changes to **AgentGuard** are documented in this file.
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
