# AgentGuard — Operations Runbook

**Version:** 0.9.2  
**Owner:** Mohamed Gabsi (`@Medgabsi99`)  
**Audience:** Any engineer operating, updating, monitoring, or troubleshooting AgentGuard.

---

## 1. Environments

| Environment | Template | `APP_ENV` | `DEMO_MODE` | Default RPM | Default Daily Cost Cap |
| :--- | :--- | :--- | :--- | ---: | ---: |
| Local dev | `deploy/env/dev.env.example` | `dev` | `true` | `60` | `$1.00` |
| Test / CI | `deploy/env/test.env.example` | `test` | `true` | `120` | `$0.10` |
| Production demo | `deploy/env/production.env.example` | `production` | `true` | `10` | `$0.25` |

All settings live in `agentguard/config.py` (`AppSettings.from_env()`). Never commit `.env` or `.streamlit/secrets.toml`.

---

## 2. Start & Stop

### Option A — Local Python (`uv`)
```bash
# Start Firewall API
uv run uvicorn agentguard.api:get_default_app --factory --host 127.0.0.1 --port 8000

# Start Dashboard (separate terminal)
uv run streamlit run dashboard/app.py
```
Stop with `Ctrl+C` in each terminal.

### Option B — Full 4-Service Docker Compose Stack
Services: `log-db` (`8002` internal), `firewall-api` (`8000`), `target-agent` (`8001`), `dashboard` (`8501`).
```bash
cp deploy/env/dev.env.example .env
# Edit .env locally (set AGENTGUARD_API_KEY and optional GEMINI_API_KEY)
docker compose up --build -d
docker compose ps
```
### Option C — Distributed Multi-Replica Stack (Redis + Postgres)
Services: `redis` (`redis:7-alpine`), `postgres` (`postgres:16-alpine`), `log-db` (Postgres-backed), `firewall-api-1` (`8010`), `firewall-api-2` (`8011`).
```bash
docker compose -f docker-compose.distributed.yml up --build -d
uv run python scripts/e2e_distributed_smoke.py
docker compose -f docker-compose.distributed.yml down -v
```

Stop (preserving log volume):
```bash
docker compose down
```
Stop and wipe synthetic logs:
```bash
docker compose down -v
```

---

## 3. Update & Release Flow

1. Update version consistently in `pyproject.toml`, `agentguard/__init__.py`, `target_agent/__init__.py`, `benchmark/__init__.py`, `tests/test_setup.py`, and `CHANGELOG.md`.
2. Run local checks:
   ```bash
   uv run ruff check .
   uv run ruff format --check .
   uv run bandit -c pyproject.toml -r agentguard target_agent benchmark dashboard
   uv run pip-audit --skip-editable --ignore-vuln CVE-2026-137940
   uv run pytest -m "not live_api"
   uv run python -m benchmark.runner --mode replay --min-block-rate 0.90 --max-fp-rate 0.05
   ```
3. Commit to `main`, push, and create a semantic version tag:
   ```bash
   git tag -a v0.4.0 -m "Release v0.4.0"
   git push origin main --tags
   ```
4. `.github/workflows/ci.yml` runs lint, tests, replay gate, adaptive/judge CI gate, `bandit`, `pip-audit`, `gitleaks`, builds & pushes `ghcr.io/<owner>/agentguard:0.4.0`, creates a GitHub Release, and calls `RENDER_DEPLOY_HOOK_URL`.

---

## 4. Monitoring, Metrics & Alerts

- **Liveness:** `GET /health` (unauthenticated, returns `status`, `service`, `version`, `env`, `demo_mode`).
- **Readiness:** `GET /ready` (verifies policy YAML loaded, auth present in production, and demo notice).
- **Metrics:** `GET /metrics` (JSON) and `GET /metrics/prom` (Prometheus `0.0.4` text format), both requiring `X-API-Key`:
- **Audit integrity verification:** run `uv run agentguard-verify-audit reports/runs/audit.jsonl` (supports `--strict` and `AGENTGUARD_AUDIT_SIGNING_KEY` for HMAC-SHA256).
  - `requests_total`, `decisions.{allow,deny,confirm}`
  - `http_errors_5xx`, `rate_limited_429`, `unauthorized_401`, `error_rate`
  - `latency_ms.{median,p95}` (rolling 1,000-request window)
  - `cost_usd.{total_process,daily_spent,daily_cap}`
  - `alerts_active`
- **Structured logs:** single-line redacted JSON to stdout (`JsonLogFormatter`).
- **Alert thresholds (configurable via env vars):**
  - `HIGH_ERROR_RATE`: triggers when `error_rate >= AGENTGUARD_ERROR_RATE_ALERT` (default `0.10` / 10%).
  - `HIGH_DAILY_COST`: triggers when `daily_spent / daily_cap >= AGENTGUARD_COST_ALERT_RATIO` (default `0.80` / 80%).
- **Traces:** local JSONL (`AGENTGUARD_OTEL_LOG`) and optional OTLP/HTTP export to Langfuse Cloud / Jaeger / Tempo.

---

## 5. Rollback Strategy (< 5 Minutes)

### Render (Hosted Free Tier)
1. Open Render Dashboard -> `agentguard-firewall-api` -> **Events / Deploys** (~30 s).
2. Click the previous green deploy and choose **Rollback to this deploy** (~1–2 min).
3. Verify `GET https://<service>.onrender.com/ready` returns HTTP `200` and `"ready": true`.

### Docker / GHCR (Self-Hosted)
1. Pin previous immutable tag (e.g. `ghcr.io/medgabsi99/agentguard:0.2.0` or `sha-<prev>`) in `docker-compose.yml` or override image env.
2. Run `docker compose pull && docker compose up -d` (~30–60 s).
3. Verify `GET http://127.0.0.1:8000/ready` and `docker compose ps` (`healthy`).

### Verified Local Rollback Drill (2026-12-27)
Executed locally against `uvicorn agentguard.api:get_default_app`:
1. Known-good `v0.3.0` (`APP_ENV=production`, strong key): `/ready` returned HTTP **`200`** (`ready: true`).
2. Simulated broken deploy (`APP_ENV=production`, missing `AGENTGUARD_API_KEY`): process refused startup and exited **`1`** (fail-closed), `/health` unreachable (`0`).
3. Restored known-good config and restarted: `/ready` returned HTTP **`200`** (`ready: true`) in **`1.54 s`**.

### Verified Docker Container Rollback Drill (2026-12-27)
Executed against `agentguard:0.5.0` (`647 MB`, Docker Desktop 4.102.0 / Engine 29.10.1):
1. Misconfigured container (`APP_ENV=production`, empty `AGENTGUARD_API_KEY`): exited **`1`** (fail-closed startup).
2. Restored container with valid config: `/ready` returned HTTP **`200`** in **`1.58 s`**.
3. Live 4-service stack check (`uv run python scripts/e2e_compose_smoke.py`): **4/4 healthy**, UID **`10001`**, `read_only_rootfs: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, cross-container multi-turn chaining blocked (`TAINT_UNAPPROVED_TARGET`), `log-db` persisted `5/5` events (`3` blocked).

---

## 6. Load Test Baseline (Locust 2.48.0)

Reproduce with:
```bash
uv run locust -f tests/load/locustfile.py --headless -u 15 -r 5 -t 12s --host http://127.0.0.1:8000
```
Measured locally (2026-12-27, single `uvicorn` worker, Windows, SQLite WAL + redacted JSONL audit + OTel JSONL, zero Gemini calls):
- **`3,391` requests, `0` failures (`0.0%`), `305.06 req/s`**
- Latency: **median `11 ms`**, **avg `12.63 ms`**, **p95 `29 ms`**, **p99 `39 ms`**, **max `57.6 ms`**.
*(Note: requests invoking the Layer 4 LLM judge are bounded by external Gemini latency ~950 ms p95 and Free Tier 15 RPM.)*

---

## 7. Troubleshooting

| Symptom | Likely Cause | Action |
| :--- | :--- | :--- |
| API exits immediately with `RuntimeError: AGENTGUARD_API_KEY` | `APP_ENV=production` with missing/weak key (< 16 chars) | Generate key via `python -c "import secrets; print(secrets.token_urlsafe(32))"` and set env var. |
| `401 Unauthorized` | Wrong or missing `X-API-Key` | Confirm header matches `AGENTGUARD_API_KEY`. |
| `429 Too Many Requests` | Per-client RPM limit hit | Wait `Retry-After` seconds or adjust `AGENTGUARD_API_RPM`. |
| `JUDGE_COST_CAP_FAIL_CLOSED` | Daily spend cap reached | Wait for UTC midnight reset or raise `AGENTGUARD_DAILY_COST_CAP_USD`. |
| `JUDGE_ERROR_FAIL_OPEN_WARNING` | Read-only tool allowed while judge errored | Check `GEMINI_API_KEY`, network, and quota; inspect OTel spans marked `ERROR`. |
| Dashboard shows `Authentication not configured` | `APP_ENV=production` with no token or OIDC `[auth]` | Configure `.streamlit/secrets.toml` `[auth]` or `AGENTGUARD_DASHBOARD_TOKEN`. |
| Render free tier cold start (30–60 s) | Idle spin-down after 15 min | Normal on Render Free plan; retry `/health`. |

---

## 8. Pre-Launch Checklist

- [x] Unit & integration tests passing (`uv run pytest -m "not live_api"`).
- [x] Ruff lint & format clean; `bandit` clean; `pip-audit` clean (1 documented unfixed upstream CVE `CVE-2026-137940`).
- [x] Benchmark & red-team reports up to date with real executed numbers.
- [x] Zero secrets in working tree (and `.gitleaks.toml` + `.pre-commit-config.yaml` configured).
- [x] `README.md`, `THREAT_MODEL.md`, `RUNBOOK.md`, `CHANGELOG.md`, and MIT `LICENSE` present.
- [x] First Git commit pushed to `github.com/Medgabsi99/AgentGuard` (`782731f`, tag `v0.3.0` released, currently `PRIVATE`).
- [x] Remote GitHub Actions CI + `gitleaks` + Node.js 24 actions verified green on `main` (run `52032332346`, plus `52035125752` on `70ae551`).
- [x] Docker image build & publish verified green in GHCR CI (`build-and-publish`).
- [x] Live Render free-tier API deployed at `https://agentguard-firewall-api.onrender.com` (`/health` `200`, `/ready` `200` with `judge_configured: true`, unauth `/v1/evaluate` `401`).
- [x] `RENDER_DEPLOY_HOOK_URL` GitHub Actions secret configured for automatic tag-triggered deploys.
- [x] Repository visibility switched to `PUBLIC` (`https://github.com/Medgabsi99/AgentGuard`) with live dashboard (`https://agentguard-dashboard.streamlit.app`) and API landing page (`https://agentguard-firewall-api.onrender.com`).
- [x] DevSecOps container supply chain verified green in CI run `52295243660`: Trivy pre-push scan (`0` fixable `HIGH`/`CRITICAL` on `debian 13.8` + Python packages), `agentguard-sbom.spdx.json` artifact (`364 KB`), Buildx provenance/SBOM attestations, and Cosign keyless OIDC signature (`sha256:4d742ecb0547893deef6adb9f5ba90c5b7f58f3db377899813a13495b9e3d194`).

### Verify Signed GHCR Image (Cosign Keyless)

```bash
cosign verify \
  --certificate-identity-regexp "^https://github.com/Medgabsi99/AgentGuard/\.github/workflows/ci\.yml@refs/(heads/main|tags/v.*)$" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  ghcr.io/medgabsi99/agentguard:main
```
