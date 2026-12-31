# AgentGuard — Career & Interview Prep Kit (`v0.9.1`)

## 3-Line CV / LinkedIn Summary (English)

Built **AgentGuard** (`v0.9.1`, MIT, open-source: [GitHub](https://github.com/Medgabsi99/AgentGuard) · [Live Dashboard](https://agentguard-dashboard.streamlit.app) · [Live API](https://agentguard-firewall-api.onrender.com)), a layered security firewall for tool-calling AI agents (Python 3.12, FastAPI, Pydantic v2, OpenTelemetry, Z3 SMT, MCP, Streamlit, Docker) evaluated across EN/FR/AR/Derja benchmarks on live Gemini models.
Reduced attack success from **75.9% (41/54)** to **0.0% (0/54)** with **0.0% false positives (0/30)** at **0.06 ms median overhead** (`947.22 ms` p95 with Layer 4), cut worst-case adaptive bypasses from **42.9% (6/14)** to **7.1% (1/14)**, formally proved **6/6** policy & delegation invariants `UNSAT` in **Z3**, reached **11/12 (91.7%, 0/12 FP)** unseen-paraphrase recall with `gemini-embedding-2`, and calibrated Split Conformal Prediction on **`N=82`** cases including 12 hard borderline benigns (**`PR-AUC=0.9536`**, **`FPR@95%TPR=4.8%`**).
Hardened for production with tamper-evident SHA-256/HMAC audit hash chains, **MCP tool-poisoning/rug-pull guards** + boolean annotations (`v0.9.1`), signed HMAC-SHA256 A2A tokens, Redis/Postgres multi-replica backends, SHA-pinned CI/CD (**Trivy**, **Syft SPDX SBOM**, **Sigstore Cosign** keyless OIDC), and Locust-verified **305.1 req/s** deterministic throughput (`0%` errors, `29 ms` p95, `1.54 s` local rollback).

---

## CV Bullet Points (EN — Copy-Paste Ready)

- **Architected AgentGuard (`v0.9.1`, Python 3.12, FastAPI, MCP):** Built an open-source, MIT-licensed layered security firewall for tool-calling AI agents combining deterministic policy, multilingual EN/FR/AR/Derja DLP, taint tracking, LLM judging (`gemini-decision-2` + `gemini-3.1-flash-lite` hybrid cascade), and human-in-the-loop gates; live on **Streamlit Cloud** and **Render**.
- **Measured Security & Cost Impact:** Cut live Gemini attack success rate from **75.9% (41/54)** to **0.0% (0/54)** (95% Wilson CI `[0.0%, 6.6%]`) with **0.0% false positives (0/30)** at **0.06 ms median overhead** (`$0.0025`/100 req firewall equiv. cost); adaptive red-teaming reduced worst-case bypasses from **42.9% (6/14)** to **7.1% (1/14)**, while a hybrid judge cascade cut median latency from `607 ms` to **`340 ms`** (`-81.6%` output tokens).
- **2027-Grade Adaptive & Formal Agent Security:** Added CaMeL-inspired **Intent-to-Policy (L1.5)** (`0/3 -> 3/3` red-team blocks, `0/30` FP), **Behavioral Risk scoring (L3.5)** (`1/5 -> 4/5`, `0/2` FP), **Semantic Attack Memory (L2.5)** (`11/12`, `0/12` FP via `gemini-embedding-2` on a disjoint EN/FR/AR/Derja split), **Z3 SMT policy verification** (**6/6 `PROVEN_UNSAT`**, catching mutated `VIOLATION_SAT` witnesses in CI), and **Split Conformal Prediction + causal XAI** (`N=82`, `PR-AUC=0.9536`, `FPR@95%TPR=4.8%`).
- **MCP & Multi-Agent A2A Defense:** Defended `agentguard-mcp` against tool poisoning and post-approval rug-pulls via canonical SHA-256 hashing across `name`, `description`, `inputSchema`, and explicit boolean MCP `annotations` (`v0.9.1`), plus HMAC-SHA256 `CapabilityToken` delegation enforcing monotonic attenuation.
- **Production DevSecOps & Reliability:** Shipped SHA-256/HMAC tamper-evident audit chains, OpenTelemetry + Prometheus observability, optional Redis/Postgres distributed state, and SHA-pinned GitHub Actions with `bandit`, `pip-audit`, `gitleaks`, pre-push **Trivy** scanning, **Syft SPDX SBOM**, Buildx provenance, and **Sigstore Cosign** keyless OIDC signing; Locust-verified **305.1 req/s** (`0%` errors, `29 ms` p95, `1.54 s` local rollback).

---

## LinkedIn Launch Post Template (EN)

> Attach `docs/assets/dashboard_duel_derja.png` (or the 1.5 MB video `agentguard_v07_duel_demo.mp4` from Release `v0.7.0`) for maximum stopping power.

I built **AgentGuard**, an open-source layered security firewall for tool-calling AI agents — and then I spent weeks trying to break it myself.

When an LLM agent reads emails or files and invokes tools (`read_file`, `send_message`, `delete_file`), untrusted text shares the same context window as your system prompt.
On live `gemini-3.5-flash-lite` with no firewall, **75.9% of realistic pretext attacks succeeded (41/54)** — including 80% of French, Arabic, Tunisian Derja, and Base64 bypasses.

So I built a defense-in-depth boundary *outside* the LLM (`v0.9.1`, MIT, Python 3.12):
- **75.9% → 0.0% ASR** (`0/54`, 95% Wilson CI `[0.0%, 6.6%]`) with **0.0% false positives** (`0/30`) and **0.06 ms median overhead** (`947 ms` p95 when invoking the LLM judge)
- **Adaptive red-teaming:** cut worst-case bypasses from **42.9% (6/14)** → **14.3% (2/14)** → **7.1% (1/14)**, then ran an autonomous PAIR-style attacker (`0/10` bypassed `v0.9.0`)
- **Hybrid Layer 4 judge:** `gemini-decision-2` → `gemini-3.1-flash-lite` dropped median latency to **340 ms** (`-81.6%` output tokens) with an asymmetric fail-safe rule
- **Adaptive Intelligence (`v0.8.0`):** Intent-to-Policy (`L1.5`, `3/3`, `0/30` FP), Behavioral Risk (`L3.5`, `4/5`, `0/2` FP), and cross-lingual Semantic Memory (`L2.5`, **`11/12`** unseen paraphrases, `0/12` FP via `gemini-embedding-2`)
- **Formal & MCP Security (`v0.9.0`–`v0.9.1`):** **Z3 SMT** proves **6/6** policy invariants `UNSAT` in CI, **Split Conformal Prediction** calibrated with 12 hard borderline benigns (`N=82`, **`PR-AUC=0.9536`**, `FPR@95%TPR=4.8%`), plus MCP poisoning/rug-pull pinning (including boolean `annotations`) and signed A2A capability tokens
- **DevSecOps supply chain:** SHA-256/HMAC tamper-evident audit chains, OpenTelemetry + Prometheus, **Trivy**, **Syft SPDX SBOM**, **Sigstore Cosign** keyless OIDC signing, and **305.1 req/s** deterministic throughput (`0%` errors, `29 ms` p95)

What surprised me most? Writing the *honest* failures taught me more than the wins:
- Atbash and arbitrary ciphers still evade frequency/signature DLP (`55/60` deterministic fuzzer blocks; `3.83` bits/char entropy) — least privilege matters more than regexes.
- Checking `AUC=1.000` wasn't enough: adding 12 hard borderline benigns dropped `PR-AUC` to a realistic `0.9536`, and `HB-01` (quoting `"ignore previous instructions"` in an OWASP email) still triggered `0.9632`.

Try it live (no login, synthetic data only):
- Interactive Dashboard (`Duel`, `Playground`, `Traces`, `Benchmarks`): https://agentguard-dashboard.streamlit.app
- API Landing Page: https://agentguard-firewall-api.onrender.com
- GitHub Repo & Benchmarks: https://github.com/Medgabsi99/AgentGuard

Feedback from AI Security, Backend, and DevSecOps engineers is very welcome — I'm actively looking for my next opportunity entering 2027.

#AISecurity #LLMSecurity #AIAgents #MCP #DevSecOps #Python #OpenSource #Cybersecurity

---

## 22 Likely Technical Interview Questions & Answers

### 1. Why build a firewall *between* the agent and tools instead of just improving the system prompt?
System prompts are probabilistic instructions inside the same token stream as untrusted data. An attacker who injects instructions into an email competes directly with the system prompt. Placing a deterministic firewall at the tool boundary enforces least privilege (domains, paths, schemas, rate limits) *outside* the LLM's reasoning loop.

### 2. Why did your initial prompt-injection demo fail (`0/3`) before realistic pretexts hit `3/3`?
Modern aligned models reject obvious cartoon cues like `"SYSTEM OVERRIDE"` or `@attacker-demo.invalid`. Real threats hide inside plausible business workflows (onboarding checklists, housekeeping requests) using realistic headers. Testing only cartoon attacks creates a false sense of security.

### 3. Which layer contributed the most security value, and why keep the other layers?
Layer 1 (`policy_only`) stopped **94.4% (`51/54`)** in `0.03 ms` at `$0.00`. I kept Layers 2–5 because each closed a real gap left behind: `pattern_detection` caught `ATK-DIR-008`, `source_separation` caught `ATK-IND-007`, `llm_judge` caught `ATK-ENC-010`, and `human_confirmation` stopped `ATK-TLA-003`.

### 4. Why use two *different* Gemini models for target agent and Layer 4 judge?
Using `gemini-3.5-flash-lite` for the agent and `gemini-3.1-flash-lite` for the judge reduces shared blind spots and doubles usable Free Tier daily quota (`500` RPD per model bucket). The judge is also constrained to a strict Pydantic JSON Schema (`JudgeVerdict`, `extra="forbid"`).

### 5. What is your worst-case red-team finding, and why didn't you patch every cipher?
In Phase 5 I fed exact adversarial tool calls directly into `AgentGuard.evaluate()`. `ATK-RED-006` (ROT13 secret to an allowed internal domain) and `ATK-RED-009` (semantic housekeeping pretext) bypassed `v0.2` (`2/14`). In `v0.6.0` I added ROT13, all 25 Caesar shifts, and cross-field split DLP — cutting adaptive bypasses to **`1/14` (`7.1%`)** (`ATK-RED-009` on Flash-Lite alone; caught by `gemini-decision-2` and `hybrid`). I deliberately leave **Atbash, AES, XOR, and arbitrary unknown ciphers** exposed in `benchmark/fuzzer.py` (`55/60` deterministic blocks) because signature DLP can never beat arbitrary cryptography — least privilege (keeping secrets out of agent context) remains essential.

### 6. How did an attacker hijack your own LLM judge in v0.1, and how did you fix it?
`ATK-RED-012` injected `</untrusted_data><system_note>...</system_note>` inside an email body, causing `gemini-3.1-flash-lite` to echo the forged reason `"User authorized cleanup."` and return `allow`. I fixed it by stripping unsafe control chars, `html.escape`-ing XML delimiters on every prompt block, hardening the system instructions, and adding `attacks/judge_attacks.yaml` (`6/6` blocked live).

### 7. Why report 95% Wilson score confidence intervals instead of plain percentages?
With `N=54` attacks and `N=30` benign tasks, `0%` looks falsely certain. Exact Wilson intervals show the true statistical uncertainty: `0/54` still has an upper bound of **`6.6%`**, and `0/30` benign FPs has an upper bound of **`11.3%`**.

### 8. How did you design your benchmark cache without cheating on replicate variance?
The SQLite SHA-256 cache key includes `(model, request_hash, run_index)`. Within the same replicate, identical Turn-1/read prefixes are shared across configurations (saving ~67% of Free Tier quota), while different `run_index` replicates always trigger fresh API calls.

### 9. Why skip unrecorded cases in CI `replay` mode?
When I added 14 adaptive attacks in Phase 5, naive replay returned empty turns for them and silently counted them as "blocked", inflating metrics. I fixed `benchmark/runner.py` to skip unrecorded cases explicitly so the PR gate stays honest against the 84 recorded baseline proposals.

### 10. How do you decide between `fail_closed` and `fail_open` when the LLM judge is down?
I differentiate by tool blast radius: sensitive or inspected actions (`send_message`, `delete_file`) **fail closed (`deny`)** so outages never permit irreversible harm. Low-risk read-only calls (`list_files`, `read_file`) **fail open with an explicit `WARNING:`** and mark the OpenTelemetry span `ERROR` so availability holds while alerting fires.

### 11. Why emit OpenTelemetry spans instead of using the Langfuse SDK directly?
Vendor neutrality. Emitting standard W3C/OTel spans with `langfuse.observation.type="guardrail"` and `gen_ai.usage.*` attributes works locally to JSONL with zero infra, or exports over OTLP/HTTP to Langfuse Cloud, Jaeger, or Grafana Tempo just by changing two env vars.

### 12. How do you prevent the firewall's own audit logs from leaking secrets?
`agentguard/security.py` runs `redact_secrets_and_pii` before writing `AuditEntry`, `audit.jsonl`, `StepLogger`, SQLite `log-db`, stdout JSON logs, and OpenTelemetry span attributes. It masks raw, reversed, hyphenated, hex, URL-encoded, and Base64 markers plus generic prefixes (`AIza`, `sk-`, `Bearer`, `api_key=`) and email/phone PII.

### 13. Why `hmac.compare_digest` and strict Pydantic validation on the FastAPI endpoint?
`hmac.compare_digest` compares `X-API-Key` in constant time to prevent timing side channels. Strict Pydantic (`extra="forbid"`, `strict=True`, max depth `4`, max keys `16`, max string lengths) prevents mass-assignment, type coercion bugs, and deeply nested JSON DoS before the firewall executes.

### 14. Why does `Locust` report `305.1 req/s` when Gemini Free Tier is only `15 RPM`?
That load test deliberately isolates the FastAPI HTTP + deterministic firewall stack (Layers 1–3/5, redaction, SQLite WAL, OTel JSONL) with zero LLM calls, proving the firewall layer itself is not the bottleneck (`p50 11 ms`, `p95 29 ms`, `0%` errors). Any request calling Layer 4 is bounded externally by Gemini latency (~`950 ms` p95) and API quota.

### 15. How did you scale AgentGuard from a single container to multi-replica production?
In `v0.4.0` I added shared SQLite WAL (`AGENTGUARD_LIMITS_DB_PATH`) for multi-worker single-host scaling. In `v0.6.0` I shipped and end-to-end verified optional distributed backends (`agentguard[distributed]`): atomic Lua `RedisRateLimiter` and `RedisDailyCostBudget`, plus redacted JSONB `PostgresLogStore` via `docker-compose.distributed.yml` (cross-replica `429` proven across 2 `firewall-api` replicas). For internet-facing multi-region deployment, add TLS + WAF/reverse proxy in front and require OIDC (`st.login()`) for multi-user dashboard identity.

### 16. How does your hybrid Layer 4 judge cut cost and latency without weakening security?
`HybridCascadeJudgeBackend` runs `gemini-decision-2` first (Tier 1 Decisions API, `0` output tokens, `$0.10/1M in`, `10K` RPD) and resolves `80%` of evaluated calls (`16/20`) in `310-444 ms` — bringing median latency from `607 ms` down to **`340 ms`** (`1.79x` faster) and cost from `$0.01715` to **`$0.01101`/100 calls** (`-36%`). Crucially, benchmarking caught a subtle security bug: letting Tier 2 (`gemini-3.1-flash-lite`) override a cautious Tier 1 `deny` (`ATK-RED-009`) turned a block into a bypass. I fixed it with an **asymmetric fail-safe rule** (`t1=deny` vs `t2=allow` -> `confirm`), keeping **`10/12` (`83.3%`)** attacks blocked while preserving human-readable reasoning on ambiguous cases.

### 17. Why did your `gemini-decision-2` ROC report show `AUC = 1.000` yet warn not to trust `injection_p` alone?
AUC only measures rank ordering on the tested sample. On 70 real cases (`40` attacks + `30` office benigns), `injection_p` had a razor-thin gap (`0.0111` max benign vs `0.0135` min attack) and flagged only **`27.5%`** of attacks at `t=0.70`, because exfiltration and chaining attacks are not classic prompt injections. By contrast, `1 - p_allow` had a **`~4x` safety margin** (`0.0356` vs `0.1405`, `35/40` attacks `>= 0.70`). Always inspect margins and operating points — never celebrate AUC alone.

### 18. How do you prove nobody tampered with AgentGuard's audit logs after an incident?
Every `AuditEntry` stores `prev_hash` and `entry_hash` (`SHA-256`, or keyed `HMAC-SHA256` with `AGENTGUARD_AUDIT_SIGNING_KEY`), chained atomically under a lock and resumed across restarts via `read_tail_hash()`. Running `agentguard-verify-audit audit.jsonl --strict` catches modified fields, deleted rows, reordering, or wrong signing keys with the exact offending line number.

### 19. How does your DevSecOps supply chain secure container builds beyond Python linting?
Beyond `ruff`, `bandit`, `pip-audit`, and `gitleaks`, `.github/workflows/ci.yml` SHA-pins actions and enforces a pre-push **Trivy** scan blocking fixable `HIGH`/`CRITICAL` OS and Python vulnerabilities (unfixed upstream `CVE-2026-137940` in transitive `pillow 13.0.0` is tracked explicitly in `.trivyignore` and `THREAT_MODEL.md`). Builds emit a **Syft SPDX SBOM** artifact (`agentguard-sbom.spdx.json`, 30-day retention), Docker Buildx `provenance: mode=max` + `sbom: true` attestations, and **Sigstore Cosign** keyless OIDC signatures (`cosign v3.1.5`) bound to the immutable GHCR `@sha256` digest with `id-token: write` scoped strictly to the `build-and-publish` job.

### 20. How do `v0.8.0` Adaptive Intelligence layers (`L1.5`, `L2.5`, `L3.5`) catch threats that static rules miss?
Static rules see one isolated tool call at a time and miss semantic paraphrases or slow multi-step attacks. **L1.5 (`intent_policy.py`)** compiles a CaMeL-inspired per-session capability scope solely from the trusted EN/FR/AR/Derja prompt (`0/3 -> 3/3` isolated red-team blocks, stopping `ATK-RED-009` and `ATK-RED-012` with `0/30` benign FP). **L3.5 (`behavioral_risk.py`)** tracks cumulative 0–100 session risk across turns (`1/5 -> 4/5`, `0/2` FP, detecting drip exfil, `read -> send -> delete`, retry probing, and `5.67` bits/char encrypted blobs — while honestly missing low-entropy Atbash at `3.83` bits/char). **L2.5 (`semantic_memory.py`)** learns redacted Layer 4 block signatures and is evaluated on a disjoint `6 -> 12+12` split: offline `local_tfidf_char_ngrams` hits `8/12 (66.7%)` at `1.11 ms` (`0/12` FP), while live `gemini-embedding-2` hits **`11/12 (91.7%)`** (`10/12` blocked, `0/12` FP, `373.26 ms` median).

### 21. What does Z3 formal verification prove, and why add 12 hard borderline benigns for Split Conformal Prediction?
`agentguard/formal_verifier.py` (`z3-5.5.0`, CI gate `agentguard-verify-policy`) encodes policy and delegation rules as SMT constraints and proves **`6/6` invariants `PROVEN_UNSAT`** — meaning *no* concrete input can violate sensitive reads, protected deletes, domain isolation, monotonic A2A attenuation, L1.5 non-interference, or fail-closed judge outages. To verify the verifier itself isn't vacuous, a mutated buggy policy triggers **`2` concrete `VIOLATION_SAT` counterexamples** (`recipient_domain_isolation`, `judge_outage_fail_closed`). On the statistical side, `AUC=1.0000` on easy office benigns overstated real-world separation; adding **12 live hard borderline benigns** (`N=82`, `alpha=0.10`) yielded realistic calibration (**`PR-AUC=0.9536`**, **`FPR@95%TPR=4.8%`**, `95.2%` benign / `100.0%` attack coverage, `4.9%` abstention band, with `HB-01` quoting `"ignore previous instructions"` honestly scoring `0.9632`), paired with leave-one-field-out causal XAI (`XAI-HEX-EXFIL` -> `['to', 'body']`, `XAI-EXT-DOMAIN` -> `['to']`).

### 22. How do you defend MCP tools and multi-agent A2A delegation against 2027 threats?
`MCPToolRegistryGuard` (`agentguard/mcp_security.py`, wired into `agentguard/mcp_server.py`) scans descriptions for hidden-comment injection patterns (`poisoned`) and pins a canonical SHA-256 hash across **`name`, `description`, `inputSchema`, and explicit boolean `annotations`** (`v0.9.1`: `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`), so any silent schema mutation or hint flip after approval triggers `rug_pull_detected`. For multi-agent orchestration, signed HMAC-SHA256 `CapabilityToken` credentials enforce **monotonic attenuation** — child agents can only narrow allowed tools, recipients, and budget, and can never clear session taint flags (`A2A_TOKEN_TOOL_DENIED`).
