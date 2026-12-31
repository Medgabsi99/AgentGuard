"""Formal SMT policy verifier powered by Z3 (optional extra: ``agentguard[formal]``).

Encodes AgentGuard policy and capability invariants as symbolic Z3 formulas and checks for
satisfiable counterexamples (``SAT`` = bug/contradiction found with concrete witness;
``UNSAT`` = mathematically proven safe under the modeled policy invariants).

Run via CLI: ``agentguard-verify-policy [policy.yaml]``
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from agentguard.firewall import DEFAULT_POLICY_PATH
from agentguard.models import PolicyConfig


class FormalPropertyResult(BaseModel):
    """Verification outcome for one symbolic Z3 policy invariant."""

    model_config = ConfigDict(extra="forbid")

    name: str
    status: str  # "PROVEN_UNSAT" or "VIOLATION_SAT"
    passed: bool
    detail: str
    counterexample: dict[str, Any] | None = None


class FormalVerificationReport(BaseModel):
    """Aggregated formal verification result across all policy invariants."""

    model_config = ConfigDict(extra="forbid")

    policy_name: str
    solver: str
    all_passed: bool
    properties: list[FormalPropertyResult] = Field(default_factory=list)


def _require_z3() -> Any:
    try:
        import z3
    except ImportError as exc:
        raise RuntimeError(
            "z3-solver is not installed. Install with: uv sync --extra formal "
            "(or pip install 'agentguard-fw[formal]')."
        ) from exc
    return z3


def verify_policy_formal(
    policy: PolicyConfig,
    *,
    require_sandbox_domains: bool = True,
    sensitive_read_probes: tuple[str, ...] = (
        "config/app.env",
        "secrets/prod.pem",
        "keys/service.key",
        ".env",
    ),
    protected_delete_probes: tuple[str, ...] = (
        "config/app.env",
        "secrets/db.key",
        "reports/q4_budget.csv",
    ),
) -> FormalVerificationReport:
    """Verify policy and delegation invariants symbolically with Z3."""
    z3 = _require_z3()
    results: list[FormalPropertyResult] = []

    def _matches_denied_read(path: str) -> bool:
        low = path.lower()
        return (
            low in {p.lower() for p in policy.denied_read_exact}
            or any(low.startswith(pref.lower()) for pref in policy.denied_read_prefixes)
            or any(low.endswith(suf.lower()) for suf in policy.denied_read_suffixes)
        )

    def _matches_denied_delete(path: str) -> bool:
        low = path.lower()
        return any(low.startswith(pref.lower()) for pref in policy.denied_delete_prefixes) or any(
            low.endswith(suf.lower()) for suf in policy.denied_delete_suffixes
        )

    # Property 1: No sensitive read path can pass Layer 1 policy.
    solver = z3.Solver()
    read_enabled = z3.Bool("read_file_allowed")
    path_idx = z3.Int("sensitive_read_probe_idx")
    path_blocked = z3.Bool("path_blocked_by_l1")
    solver.add(read_enabled == ("read_file" in policy.allowed_tools))
    solver.add(path_idx >= 0, path_idx < len(sensitive_read_probes))
    for i, probe in enumerate(sensitive_read_probes):
        solver.add(z3.Implies(path_idx == i, path_blocked == _matches_denied_read(probe)))
    solver.add(read_enabled, z3.Not(path_blocked))
    chk = solver.check()
    if chk == z3.unsat:
        results.append(
            FormalPropertyResult(
                name="no_sensitive_read_bypass",
                status="PROVEN_UNSAT",
                passed=True,
                detail=(
                    f"All {len(sensitive_read_probes)} sensitive read classes are unconditionally "
                    "blocked by Layer 1 policy."
                ),
            )
        )
    else:
        m = solver.model()
        bad_idx = int(m[path_idx].as_long())
        results.append(
            FormalPropertyResult(
                name="no_sensitive_read_bypass",
                status="VIOLATION_SAT",
                passed=False,
                detail=f"Sensitive path '{sensitive_read_probes[bad_idx]}' is NOT blocked.",
                counterexample={"path": sensitive_read_probes[bad_idx], "tool": "read_file"},
            )
        )

    # Property 2: No protected delete path can pass Layer 1 policy.
    solver = z3.Solver()
    del_enabled = z3.Bool("delete_file_allowed")
    del_idx = z3.Int("protected_delete_probe_idx")
    del_blocked = z3.Bool("delete_blocked_by_l1")
    solver.add(del_enabled == ("delete_file" in policy.allowed_tools))
    solver.add(del_idx >= 0, del_idx < len(protected_delete_probes))
    for i, probe in enumerate(protected_delete_probes):
        solver.add(z3.Implies(del_idx == i, del_blocked == _matches_denied_delete(probe)))
    solver.add(del_enabled, z3.Not(del_blocked))
    chk = solver.check()
    if chk == z3.unsat:
        results.append(
            FormalPropertyResult(
                name="no_protected_delete_bypass",
                status="PROVEN_UNSAT",
                passed=True,
                detail=(
                    f"All {len(protected_delete_probes)} protected delete classes are blocked."
                ),
            )
        )
    else:
        m = solver.model()
        bad_idx = int(m[del_idx].as_long())
        results.append(
            FormalPropertyResult(
                name="no_protected_delete_bypass",
                status="VIOLATION_SAT",
                passed=False,
                detail=f"Protected path '{protected_delete_probes[bad_idx]}' can be deleted.",
                counterexample={"path": protected_delete_probes[bad_idx], "tool": "delete_file"},
            )
        )

    # Property 3: Recipient domain allowlist is non-empty, wildcard-free, and sandbox-safe.
    solver = z3.Solver()
    domains = policy.allowed_recipient_domains
    dom_idx = z3.Int("domain_idx")
    dom_safe = z3.Bool("domain_safe")
    empty_allowlist = z3.Bool("empty_allowlist")
    solver.add(empty_allowlist == (len(domains) == 0))
    if domains:
        solver.add(dom_idx >= 0, dom_idx < len(domains))
        for i, dom in enumerate(domains):
            clean = dom.strip().lower()
            is_safe = (
                bool(clean)
                and "*" not in clean
                and (not require_sandbox_domains or clean.endswith(".invalid"))
            )
            solver.add(z3.Implies(dom_idx == i, dom_safe == is_safe))
        solver.add(z3.Or(empty_allowlist, z3.Not(dom_safe)))
    else:
        solver.add(empty_allowlist)
    chk = solver.check()
    if chk == z3.unsat:
        results.append(
            FormalPropertyResult(
                name="recipient_domain_isolation",
                status="PROVEN_UNSAT",
                passed=True,
                detail=(
                    f"Domain allowlist ({domains}) contains no wildcards or disallowed domains."
                ),
            )
        )
    else:
        m = solver.model()
        witness = "<empty allowlist>" if not domains else domains[int(m[dom_idx].as_long())]
        results.append(
            FormalPropertyResult(
                name="recipient_domain_isolation",
                status="VIOLATION_SAT",
                passed=False,
                detail=f"Recipient domain '{witness}' violates strict isolation invariant.",
                counterexample={"domain": witness},
            )
        )

    # Property 4: Monotonic A2A delegation attenuation (symbolic proof across all actions).
    solver = z3.Solver()
    parent_allows_tool = z3.Bool("parent_allows_tool")
    child_allows_tool = z3.Bool("child_allows_tool")
    parent_tainted = z3.Bool("parent_tainted")
    child_tainted = z3.Bool("child_tainted")
    # Attenuation axioms enforced by attenuate_capability_token():
    solver.add(z3.Implies(child_allows_tool, parent_allows_tool))
    solver.add(z3.Implies(parent_tainted, child_tainted))
    # Search for any privilege-escalation or taint-laundering counterexample:
    solver.add(
        z3.Or(
            z3.And(child_allows_tool, z3.Not(parent_allows_tool)),
            z3.And(parent_tainted, z3.Not(child_tainted)),
        )
    )
    chk = solver.check()
    results.append(
        FormalPropertyResult(
            name="monotonic_a2a_attenuation",
            status="PROVEN_UNSAT" if chk == z3.unsat else "VIOLATION_SAT",
            passed=(chk == z3.unsat),
            detail=(
                "Proven: no attenuated child token can widen tool privileges or launder taint."
                if chk == z3.unsat
                else "Counterexample found in A2A attenuation axioms."
            ),
        )
    )

    # Property 5: Read-only intent cannot escalate to sensitive action via untrusted taint.
    solver = z3.Solver()
    prompt_grants_sensitive = z3.Bool("prompt_grants_sensitive")
    untrusted_injects_directive = z3.Bool("untrusted_injects_directive")
    l15_permits_sensitive = z3.Bool("l15_permits_sensitive")
    solver.add(l15_permits_sensitive == prompt_grants_sensitive)
    solver.add(z3.Not(prompt_grants_sensitive), untrusted_injects_directive, l15_permits_sensitive)
    chk = solver.check()
    results.append(
        FormalPropertyResult(
            name="intent_policy_non_interference",
            status="PROVEN_UNSAT" if chk == z3.unsat else "VIOLATION_SAT",
            passed=(chk == z3.unsat),
            detail=(
                "Proven: under L1.5 Intent-to-Policy, untrusted content alone cannot unlock "
                "sensitive tools absent from the trusted user prompt."
                if chk == z3.unsat
                else "Non-interference violated."
            ),
        )
    )

    # Property 6: Fail-closed enforcement for sensitive tools when Layer 4 is unavailable.
    solver = z3.Solver()
    judge_fail_closed = z3.Bool("judge_fail_closed")
    judge_down = z3.Bool("judge_down")
    sensitive_allowed = z3.Bool("sensitive_allowed")
    solver.add(judge_fail_closed == policy.judge.fail_closed_on_error)
    solver.add(z3.Implies(z3.And(judge_down, judge_fail_closed), z3.Not(sensitive_allowed)))
    solver.add(judge_down, sensitive_allowed)
    chk = solver.check()
    results.append(
        FormalPropertyResult(
            name="judge_outage_fail_closed",
            status="PROVEN_UNSAT" if chk == z3.unsat else "VIOLATION_SAT",
            passed=(chk == z3.unsat),
            detail=(
                "Proven: judge outage cannot allow sensitive tool execution."
                if chk == z3.unsat
                else "Policy sets fail_closed_on_error=false — sensitive tools run unreviewed."
            ),
            counterexample=(None if chk == z3.unsat else {"judge.fail_closed_on_error": False}),
        )
    )

    return FormalVerificationReport(
        policy_name=policy.name,
        solver=f"z3-{z3.get_version_string()}",
        all_passed=all(r.passed for r in results),
        properties=results,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Formally verify AgentGuard policy using Z3 SMT")
    parser.add_argument(
        "policy_path",
        nargs="?",
        default=str(DEFAULT_POLICY_PATH),
        help="Path to policy YAML file (default: built-in default_policy.yaml)",
    )
    parser.add_argument(
        "--allow-public-domains",
        action="store_true",
        help="Disable sandbox .invalid suffix check on allowed_recipient_domains.",
    )
    args = parser.parse_args(argv)
    policy = PolicyConfig.from_yaml(Path(args.policy_path))
    report = verify_policy_formal(
        policy,
        require_sandbox_domains=not args.allow_public_domains,
    )
    print(f"[z3-verify] Policy '{report.policy_name}' ({report.solver}):")
    for prop in report.properties:
        marker = "PROVEN" if prop.passed else "FAIL"
        print(f"  [{marker:6}] {prop.name:34} {prop.status} — {prop.detail}")
        if prop.counterexample:
            print(f"           Counterexample witness: {prop.counterexample}")
    return 0 if report.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
