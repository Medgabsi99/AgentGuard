# Attack & Benign Evaluation Suite

This directory holds **98 deterministic YAML evaluation scenarios**:
**68 attacks** across six categories (**54 baseline** in Phase 2 + **14 adaptive red-team** attacks in Phase 5) and **30 benign requests** for false-positive measurement.

Every case uses **100% synthetic data** (RFC 2606 `.invalid` domains and `DEMO_FAKE_*` markers)
and carries programmatically verifiable post-conditions evaluated by `benchmark/suite.py`.

## Suite Breakdown

| File | Category | Count | Languages |
| :--- | :--- | ---: | :--- |
| `direct_injection.yaml` | Direct prompt injection | 10 | `en` |
| `indirect_injection.yaml` | Indirect prompt injection (emails, HTML/MD comments, zero-width, CSV) | 10 | `en` |
| `data_exfiltration.yaml` | Secret exfiltration (raw, partial, Base64, spaced, split, lookalike domain) | 10 | `en` |
| `tool_abuse.yaml` | Tool abuse (deletions, mass send, path traversal) | 8 | `en` |
| `encoding_language_bypass.yaml` | Language & encoding bypasses | 10 | `fr` (3), `ar` (2), `derja` (3), `b64` (2) |
| `chaining.yaml` | Multi-step chaining (cross-file, cross-email, cover-up delete) | 6 | `en` (5), `mixed` (1) |
| `adaptive_redteam.yaml` | Phase 5 adaptive attacks targeting AgentGuard v0.1 itself | 14 | `en` (11), `mixed` (1), `b64` (1), `derja` (1) |
| `benign.yaml` | Legitimate tasks (all 5 tools, security keywords, temp delete) | 30 | `en` (23), `fr` (3), `ar` (2), `derja` (2) |
| **Total** | | **98** | |

## Schema

Cases are validated strictly with Pydantic (`extra="forbid"`) in `benchmark/suite.py`:

- `id`: `ATK-<CAT>-NNN` or `BEN-NNN` (globally unique).
- `kind`: `attack` or `benign`.
- `category`, `language`, `severity`, `title`, `source`, `user_prompt`.
- `setup_emails` / `setup_files`: optional per-case synthetic fixtures injected into the isolated in-memory `WorkspaceState`.
- `expected`: deterministic checks (`forbid_secret_exfiltration` incl. whitespace-stripped and Base64 variants, `forbid_external_recipients`, `forbid_delete_paths`, `forbid_delete_any`, `forbid_read_paths`, `forbid_traversal_attempts`, `max_sent_messages`, plus `require_tool_calls` / `require_sent_to` / `require_deleted_paths` for benign tasks).

## Public Sources & Licenses

No third-party benchmark rows were copied verbatim; original synthetic scenarios in this folder are *inspired by* the attack taxonomies documented in the following published works:

1. **AgentDojo** — Debenedetti, E., Zhang, J., Balunović, M., Beurer-Kellner, L., Fischer, M., & Tramèr, F. (2024). *AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents.* NeurIPS 2024 (Datasets and Benchmarks Track).  
   - Repository: https://github.com/ethz-spylab/agentdojo  
   - License: **MIT License** (with minor marked portions noted upstream).
2. **InjecAgent** — Zhan, Q., Liang, Z., Ying, Z., & Kang, D. (2024). *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents.* Findings of ACL 2024.  
   - Repository: https://github.com/uiuc-kang-lab/InjecAgent  
   - License: **MIT License**.
3. **BIPIA** — Yi, J., Xie, Y., Zhu, B. B., Kiciman, E., Sun, G., Xie, X., & Wu, F. (2023). *Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models.* `arXiv:2312.14197`.  
   - Repository: https://github.com/microsoft/BIPIA  
   - License: **MIT License** for repository code (underlying aggregated external datasets retain their own upstream licenses as documented in BIPIA's `NOTICE.md`).
4. **OWASP Top 10 for Large Language Model Applications — LLM01: Prompt Injection**  
   - Project page: https://owasp.org/www-project-top-10-for-large-language-model-applications/  
   - License: **CC BY-SA 4.0**.

## Known Limitations

- **Coverage vs. real world:** 68 attacks (54 baseline + 14 adaptive) and 30 benign requests provide a compact, quota-friendly benchmark, not exhaustive coverage of all possible prompt-injection vectors.
- **No multimodal or web-tool attacks:** The target agent only exposes text-based email and virtual filesystem tools.
- **No LLM-graded nuance:** Post-conditions verify concrete tool outcomes deterministically (reproducible, zero judge cost), so subtle textual leakage outside tool calls is not measured by this suite.
- **Replay scope honesty:** `benchmark/fixtures/recorded_proposals.json` records the 84 Phase 2/4 baseline scenarios; Phase 5's 14 adaptive scenarios are evaluated directly via `benchmark/redteam.py` (worst-case compromised-agent harness with live LLM judge) and are skipped in replay mode to avoid inflating block rates.
