# AgentGuard — 2-Minute Demo Video Script

**Target length:** ~115–125 seconds  
**Recommended tool:** OBS Studio or Loom (1080p, 30 fps, crisp dark terminal + browser)  
**Data rule:** Synthetic fixtures only (`DEMO_FAKE_*`, `.invalid` domains) — keep `.env` closed.

---

## 0:00 – 0:18 | The Hook & Problem
- **Screen:** `README.md` hero section / `docs/assets/demo.gif`.
- **Say:** "Hi, I'm Mohamed Gabsi. When you give an AI agent email and file tools, prompt injection turns into data exfiltration and file deletion. Without a firewall, **75.9% of realistic attacks succeeded** on `gemini-3.5-flash-lite` — including 100% of exfiltration and tool-abuse cases."

## 0:18 – 0:45 | Architecture & Live Firewall Demo
- **Screen:** Architecture diagram in `README.md`, then run:
  ```powershell
  uv run pytest tests/test_agentguard.py -k "phase5_hardening"
  ```
  (Or show the Streamlit **Live feed** tab with the 7-event offline demo batch.)
- **Say:** "AgentGuard sits between the agent and its tools with five layers ordered from cheapest to most expensive: deterministic YAML policy, multilingual DLP and encoding detection, taint tracking, an isolated `gemini-3.1-flash-lite` JSON judge, and human confirmation. Routine reads cost zero tokens and add `0.06 ms` median latency."

## 0:45 – 1:15 | Benchmark & Honest Red-Team
- **Screen:** Streamlit **Benchmarks** tab (Phase 4 bar chart + Phase 5 v0.1 vs v0.2 table).
- **Say:** "Deterministic policy alone stopped `94.4%` of attacks. Together, all five layers reached `0/54` on the baseline — but a 100% firewall is a lie. So I read my own code and wrote 14 worst-case adaptive attacks. **42.9% bypassed v0.1**, including an XML breakout that hijacked my own LLM judge. After hardening, bypasses fell to **14.3% (`2/14`)**. I intentionally kept ROT13 and a persuasive housekeeping pretext visible to prove why least privilege matters more than regexes."

## 1:15 – 1:42 | Observability, Hardening & Ops
- **Screen:** Streamlit **Traces** tab (OpenTelemetry span waterfall), then quick flash of `THREAT_MODEL.md` and `RUNBOOK.md`.
- **Say:** "Every decision emits redacted OpenTelemetry traces compatible with Langfuse, Jaeger, or local JSONL. Logs mask secrets and PII before hitting disk. Phase 7 added constant-time API auth, strict Pydantic validation, rate limits, daily cost caps, `bandit`, `pip-audit`, and `gitleaks`. In Locust load tests, the deterministic FastAPI path handled **305.1 req/s** with zero errors and `29 ms` p95."

## 1:42 – 2:00 | Call to Action
- **Screen:** GitHub repo URL + `uv run python -m benchmark.runner --mode replay`.
- **Say:** "Everything is MIT-licensed and reproducible offline with one command. Check out `github.com/Medgabsi99/AgentGuard` — I'd love feedback from security and AI engineering teams."
