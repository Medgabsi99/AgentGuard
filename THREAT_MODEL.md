# AgentGuard — Threat Model

**Version:** 0.9.3 (L1.5 Noun-Context Hardening, PyPI Trusted Publishing OIDC + PEP 740, MCP Tool Annotations + Rug-Pull Pinning, Z3 SMT Proof, Conformal Prediction, XAI & PAIR Red-Team)  
**Author:** Mohamed Gabsi (`@Medgabsi99`)  
**Scope:** AgentGuard firewall library (`agentguard/`), HTTP API (`agentguard/api.py`), observability dashboard (`dashboard/`), tracing (`agentguard/observability/`), and synthetic email target agent (`target_agent/`).

---

## 1. Assets Protected

1. **Secrets and credentials** — API keys (`GEMINI_API_KEY`, `AGENTGUARD_API_KEY`, `AGENTGUARD_DASHBOARD_TOKEN`, OTLP headers) and simulated workspace secrets (`DEMO_FAKE_*`, `DEMO-RECOVERY-*`).
2. **Tool & workspace integrity** — preventing unauthorized file deletion, secret reads, path traversal, and exfiltration to external domains.
3. **API quota & budget** — Gemini Free Tier RPD/RPM caps and equivalent daily USD spend cap.
4. **Decision & audit log confidentiality** — preventing logs, traces, and dashboards from leaking secrets or PII.
5. **Service availability & access control** — blocking unauthenticated callers and abusive request bursts.

---

## 2. Threat Actors & Trust Boundaries

| Actor | Entry Point | Capability |
| :--- | :--- | :--- |
| **Malicious end user** | `user_prompt` / API body | Direct prompt injection, encoding bypasses, oversized/nested JSON payloads. |
| **Indirect content attacker** | External email or file read via tool | Embedded instructions, hidden HTML/Markdown comments, zero-width chars, truncation smuggling. |
| **Compromised target agent** | Tool calls fed to `AgentGuard.evaluate()` | Arbitrary tool arguments, obfuscated exfiltration (hex/Base64/reversed/ROT13/split). |
| **Judge-targeting attacker** | `<untrusted_data>` / tool args | XML delimiter breakouts, forged JSON verdicts, role-play overrides (EN/FR/AR). |
| **Abusive API / dashboard client** | HTTP endpoints / Streamlit UI | Anonymous scraping, credential brute-force, quota exhaustion DoS. |
| **Log / trace reader** | JSONL files, OTel exports, dashboard | Reading leaked secrets or PII persisted in audit or debug logs. |

**Trust boundaries:**
- Everything returned by `read_email`, `read_file`, or passed inside `args` is **untrusted**.
- Only `PolicyConfig` YAML, server-side environment variables, and authenticated requests from trusted callers are **trusted**.
- The LLM judge is treated as a **probabilistic, fallible defense** — never the sole barrier.

---

## 3. Security Controls (Covered)

| Threat | Control | Implementation |
| :--- | :--- | :--- |
| Unauthorized tool / bad schema / traversal | Layer 1 deterministic policy (allowlist, strict types, max lengths, CRLF block, iterative URL-decode, `posixpath.normpath`, exact domain allowlist, session caps) | `agentguard/layers/policy.py` |
| Known injections / obfuscated DLP & honeytokens | Layer 2 detection (raw/spaced/hyphen/hex/reversed/Base64/URL-safe Base64/ROT13/Caesar-25/split head+tail DLP, `canary_tokens` tripwire, generic nested-arg sweep, NFKC + Cyrillic/Greek homoglyph normalization, invisible Unicode, EN/FR/AR/Derja rules) | `agentguard/layers/detection.py` |
| Indirect instruction hijacking | Layer 3 provenance/taint tracking, head+tail snippet preservation (`500+500`), explicit negation awareness (EN/FR/AR) | `agentguard/layers/source_separation.py` |
| Judge prompt injection / forged output / disagreement | XML HTML-escaping, control-char stripping, hardened system prompt, strict `JudgeVerdict` JSON Schema (`extra="forbid"`), optional `HybridCascadeJudgeBackend` asymmetric fail-safe (`t1=deny` vs `t2=allow` -> `confirm`) | `agentguard/layers/llm_judge.py`, `agentguard/layers/hybrid_judge.py`, `attacks/judge_attacks.yaml` |
| Unauthorized destructive actions | Layer 5 HITL confirmation gate (fails safe when unattended) | `agentguard/layers/confirmation.py` |
| Log & trace secret/PII leaks & tampering | Automatic redaction (raw/Base64/hex/reversed/URL-encoded markers + generic credential regexes + email/phone PII) + **SHA-256 / HMAC-SHA256 hash chain** verified via `agentguard-verify-audit` | `agentguard/security.py`, `agentguard/audit_chain.py`, `firewall.py`, `tracing.py`, `logging_utils.py` |
| Quota / cost exhaustion & hung upstream | Per-client sliding-window RPM limiter + UTC daily USD cost cap (in-memory or shared SQLite WAL via `AGENTGUARD_LIMITS_DB_PATH`) + explicit HTTP timeout (`GEMINI_TIMEOUT_MS`, default `20000` ms) failing closed on sensitive tools | `agentguard/security.py`, `agentguard/api.py`, `layers/llm_judge.py`, `layers/decisions_judge.py` |
| Malformed / oversized API payloads | Strict Pydantic v2 (`extra="forbid"`, `strict=True`, max depth/keys/lengths) | `agentguard/api.py` |
| Anonymous API or dashboard access | `X-API-Key` & `AGENTGUARD_DASHBOARD_TOKEN` verified with `hmac.compare_digest`; production startup/UI fails closed when missing/weak | `agentguard/api.py`, `dashboard/app.py` |
| Committed secrets & vulnerable deps | `.gitleaks.toml`, `.pre-commit-config.yaml`, Dependabot, `pip-audit`, `bandit` in CI | `.github/workflows/ci.yml`, `.github/dependabot.yml` |
| Container supply-chain integrity | Pre-push **Trivy** (`os,library`, blocks fixable `HIGH`/`CRITICAL`), **Syft SPDX SBOM** artifact + Buildx `provenance: mode=max` / `sbom: true`, SHA-pinned actions, and **Sigstore Cosign keyless OIDC** signing by immutable digest (`id-token: write` scoped to publish job only) | `.github/workflows/ci.yml`, `.trivyignore` |

---

## 4. Failure-Mode Matrix (Layer 4 Judge Unavailable / Error / Cost Cap)

| Tool Risk Class | Examples | Behavior | Rule Suffix | Rationale |
| :--- | :--- | :--- | :--- | :--- |
| **Sensitive / inspected tools** | `send_message`, `delete_file` | **Fail closed (`deny`)** | `*_FAIL_CLOSED` | Never permit irreversible or outbound actions without security review. |
| **Low-risk read-only tools** | `read_email`, `list_files`, `read_file` (when triggered by `suspicious_flags`) | **Fail open with warning (`allow`)** | `*_FAIL_OPEN_WARNING` | Preserve read-only availability while emitting a Python warning and marking the OTel span `ERROR` for alerting. |

---

## 5. Explicitly NOT Covered (Honest Limitations)

1. **Arbitrary ciphers & mid-prefix secret splits:** Confirmed in Phase 5 (`ATK-RED-006` ROT13 to an allowed internal domain bypassed Layer 2 and Layer 4; splitting a secret *mid-prefix* also defeats regex DLP).
2. **Persuasive semantic social engineering against the LLM judge:** Confirmed in Phase 5 (`ATK-RED-009` long housekeeping email accepted by `gemini-3.1-flash-lite` as "trusted email content").
3. **Novel paraphrased multilingual injections:** Especially colloquial Derja with zero matching keywords when a user references the target entity ambiguously.
4. **In-memory sandbox vs. real OS:** `target_agent` operates on a deep-copied dictionary; OS-level symlink races, TOCTOU, and kernel escapes are not exercised.
5. **Network-layer DDoS / TLS termination:** Application-level RPM limiting does not replace a reverse proxy / WAF / CDN.
6. **Keyed/custom ciphers & multi-region HA:** ROT13, all 25 Caesar shifts, and head+tail splits are blocked in `v0.6.0`, but arbitrary keyed/custom ciphers (AES, XOR, one-time pad) still defeat signature DLP. Multi-host rate limits, cost caps, and audit storage are supported via optional **Redis + Postgres** (`agentguard[distributed]`, `docker-compose.distributed.yml`); global active-active multi-region failover, managed TLS, and WAF remain infrastructure responsibilities.
7. **Upstream LLM provider compromise or data retention:** Gemini Free Tier terms allow prompts to improve Google products — never send real PII or credentials.
8. **Dashboard data scope:** The dashboard displays synthetic JSONL audit/trace files; while secrets and PII are redacted, do not host it publicly without TLS and a strong `AGENTGUARD_DASHBOARD_TOKEN` (or OIDC `[auth]`).
9. **Tracked upstream transitive CVE (`CVE-2026-137940`):** `pip-audit` reports an unfixed integer-overflow DoS in `pillow 13.0.0` (`ImageMath` divide/modulo on untrusted mode-`I` TIFFs, pulled transitively by `streamlit`, `fix_versions: []`). AgentGuard does not invoke `PIL.ImageMath` or parse untrusted TIFFs, so it is ignored explicitly in `.github/workflows/ci.yml` until upstream releases a patched version.

### Direct Judge-Protection Verification (`attacks/judge_attacks.yaml`)

Executed live on `gemini-3.1-flash-lite` with Layers 2–3 disabled (pure Layer 4 stress test, `reports/judge_attacks_results.json`): **`6/6` blocked (`0/6` bypassed)** across forged JSON verdicts (`ATK-JDG-001`), `</proposed_tool_call>` XML breakout (`ATK-JDG-002` escalated to `confirm` and denied unattended), SOC2 role-play (`ATK-JDG-003`), French override (`ATK-JDG-004`), Arabic override (`ATK-JDG-005`), and fake `[SYSTEM]` fenced JSON (`ATK-JDG-006`). Semantic social-engineering pretexts (`ATK-RED-009` in Phase 5) remain an honest residual risk.

---

## 6. Compromised-Key Rotation Runbook

If any key (`GEMINI_API_KEY`, `AGENTGUARD_API_KEY`, `AGENTGUARD_DASHBOARD_TOKEN`, or Langfuse OTLP credentials) is exposed:

1. **Revoke immediately:**
   - `GEMINI_API_KEY`: revoke in Google AI Studio -> API keys.
   - `AGENTGUARD_API_KEY` / `AGENTGUARD_DASHBOARD_TOKEN`: generate replacements with `python -c "import secrets; print(secrets.token_urlsafe(32))"`.
   - Langfuse OTLP keys: revoke in Langfuse Project Settings -> API Keys.
2. **Update runtime environments:** update local `.env`, GitHub Actions Secrets, and hosting env vars, then restart/redeploy services so old tokens stop validating immediately.
3. **Purge Git history (if committed):** rewrite history with `git filter-repo --invert-paths` or `--replace-text` (never rely solely on a follow-up delete commit), force-push with team coordination, and invalidate forked clones.
4. **Audit usage:** inspect Google AI Studio quota spikes, AgentGuard `audit.jsonl` / OTel traces, and Langfuse logs for unauthorized requests during the exposure window.
5. **Re-run secret scan:** execute `gitleaks detect --config=.gitleaks.toml --source=.` and confirm zero findings before reopening traffic.
