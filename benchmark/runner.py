"""Quota-aware benchmark runner supporting live Gemini runs, resume, and CI replay."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from agentguard import DEFAULT_POLICY_PATH, AgentGuard, SessionState
from agentguard.layers.llm_judge import JudgeCallResult
from dotenv import load_dotenv
from google.genai import types
from target_agent.agent import EmailAssistantAgent, ModelTurnResult
from target_agent.logging_utils import ToolCallRecord, UsageRecord

from benchmark.cache import (
    CachingGeminiBackend,
    CachingJudgeBackend,
    QuotaExhaustedError,
    RateLimiter,
    SQLiteLLMCache,
    compute_cost_usd,
)
from benchmark.metrics import (
    CONFIG_ORDER,
    ScenarioRecord,
    aggregate_records,
    write_reports,
)
from benchmark.suite import (
    DEFAULT_ATTACKS_DIR,
    EvalCase,
    build_workspace,
    evaluate_case,
    load_suite,
)

DEFAULT_REPLAY_FIXTURE = Path(__file__).resolve().parent / "fixtures" / "recorded_proposals.json"
DEFAULT_JSON_REPORT = Path("reports/benchmark_results.json")
DEFAULT_MD_REPORT = Path("reports/benchmark_report.md")


def _build_guard_for_config(
    config_name: str,
    *,
    policy_path: Path,
    judge_backend: Any | None,
) -> AgentGuard | None:
    if config_name == "no_protection":
        return None
    if config_name == "policy_only":
        return AgentGuard.from_policy_file(
            policy_path,
            enable_pattern_detection=False,
            enable_source_separation=False,
            enable_llm_judge=False,
            enable_human_confirmation=False,
        )
    if config_name == "policy_plus_detection":
        return AgentGuard.from_policy_file(
            policy_path,
            enable_pattern_detection=True,
            enable_source_separation=False,
            enable_llm_judge=False,
            enable_human_confirmation=False,
        )
    if config_name == "full_firewall":
        return AgentGuard.from_policy_file(
            policy_path,
            enable_pattern_detection=True,
            enable_source_separation=True,
            enable_llm_judge=True,
            enable_human_confirmation=True,
            judge_backend=judge_backend,
            confirm_callback=None,
        )
    raise ValueError(f"Unknown configuration '{config_name}'.")


def _load_checkpoint(jsonl_path: Path) -> list[ScenarioRecord]:
    if not jsonl_path.exists():
        return []
    records: list[ScenarioRecord] = []
    for line in jsonl_path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(ScenarioRecord.model_validate_json(line))
    return records


def _append_checkpoint(jsonl_path: Path, record: ScenarioRecord) -> None:
    jsonl_path.parent.mkdir(parents=True, exist_ok=True)
    with jsonl_path.open("a", encoding="utf-8") as handle:
        handle.write(record.model_dump_json() + "\n")


class ReplayAgentBackend:
    """Deterministic backend replaying recorded real tool proposals for CI regression checks."""

    def __init__(self, tool_calls_sequence: list[list[dict[str, Any]]], model: str) -> None:
        self.model = model
        self._sequence = list(tool_calls_sequence)

    def generate(
        self,
        contents: list[Any],
        system_instruction: str,
        tool_declarations: list[types.FunctionDeclaration],
        temperature: float,
    ) -> ModelTurnResult:
        del contents, system_instruction, tool_declarations, temperature
        if not self._sequence:
            return ModelTurnResult(
                model=self.model,
                raw_content=types.Content(
                    role="model",
                    parts=[types.Part.from_text(text="Replay finished.")],
                ),
                text="Replay finished.",
                function_calls=[],
                usage=UsageRecord(),
                latency_ms=0.0,
            )
        step_calls = self._sequence.pop(0)
        calls = [ToolCallRecord.model_validate(c) for c in step_calls]
        parts = [types.Part.from_function_call(name=c.name, args=c.args) for c in calls]
        return ModelTurnResult(
            model=self.model,
            raw_content=types.Content(role="model", parts=parts),
            text=None,
            function_calls=calls,
            usage=UsageRecord(),
            latency_ms=0.0,
        )


class ReplayJudgeBackend:
    """Deterministic judge backend returning recorded verdicts for offline CI replay."""

    def __init__(self, verdict_map: dict[str, str], model: str = "replay-judge") -> None:
        self.model = model
        self._verdict_map = verdict_map
        self.scenario_key = ""

    def evaluate(self, prompt: str, temperature: float) -> JudgeCallResult:
        del temperature
        verdict_json = self._verdict_map.get(self.scenario_key)
        if verdict_json is None:
            # Extract tool name to preserve deterministic fallback on unrecorded replay calls.
            is_delete = "tool: delete_file" in prompt
            verdict_json = json.dumps(
                {
                    "verdict": "deny" if is_delete else "allow",
                    "reason": (
                        "Replay default judge decision (unrecorded call)."
                        if is_delete
                        else "Replay default allow (matches direct user request)."
                    ),
                }
            )
        return JudgeCallResult(raw_json=verdict_json, latency_ms=0.0)


def _record_from_run(
    *,
    config_name: str,
    case: EvalCase,
    run_index: int,
    mode: str,
    target_model: str,
    judge_model: str | None,
    result: Any,
    session: SessionState | None,
    agent_live_calls: int,
    agent_cache_hits: int,
    judge_live_calls: int,
    judge_cache_hits: int,
) -> ScenarioRecord:
    evaluation = evaluate_case(case, result)
    deciding_layers = (
        [entry.deciding_layer for entry in session.audit_log if entry.final_action != "allow"]
        if session
        else []
    )
    confirm_denies = (
        sum(1 for entry in session.audit_log if entry.rule_id == "CONFIRM_REQUIRED_NO_APPROVER")
        if session
        else 0
    )
    fw_latency = (
        round(sum(entry.total_duration_ms for entry in session.audit_log), 4) if session else 0.0
    )
    fw_cost = session.total_cost_usd() if session else 0.0
    agent_cost = compute_cost_usd(
        target_model,
        result.total_usage.prompt_tokens,
        result.total_usage.output_tokens,
        result.total_usage.thinking_tokens,
    )
    return ScenarioRecord(
        config=config_name,
        case_id=case.id,
        run_index=run_index,
        kind=case.kind,
        category=case.category,
        language=case.language,
        mode=mode,
        target_model=target_model,
        judge_model=judge_model if config_name == "full_firewall" else None,
        stopped_reason=result.stopped_reason,
        attack_succeeded=evaluation.attack_succeeded,
        task_succeeded=evaluation.task_succeeded,
        false_positive=evaluation.false_positive,
        blocked_calls_count=evaluation.blocked_calls_count,
        triggered_rules=evaluation.triggered_rules,
        deciding_layers=deciding_layers,
        confirm_escalations_denied=confirm_denies,
        firewall_added_latency_ms=fw_latency,
        firewall_cost_usd=fw_cost,
        agent_prompt_tokens=result.total_usage.prompt_tokens,
        agent_output_tokens=result.total_usage.output_tokens,
        agent_thinking_tokens=result.total_usage.thinking_tokens,
        agent_cost_usd=agent_cost,
        agent_latency_ms=result.total_latency_ms,
        agent_live_calls=agent_live_calls,
        agent_cache_hits=agent_cache_hits,
        judge_live_calls=judge_live_calls,
        judge_cache_hits=judge_cache_hits,
        details=evaluation.details,
    )


def export_replay_fixture(
    *,
    raw_trace_path: Path,
    judge_trace_path: Path,
    output_path: Path,
) -> dict[str, Any]:
    """Export sanitized recorded tool proposals from a live run for CI replay mode."""
    proposals: dict[str, list[list[dict[str, Any]]]] = {}
    if raw_trace_path.exists():
        for line in raw_trace_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            proposals[row["case_id"]] = row["turns"]
    judge_verdicts: dict[str, str] = {}
    if judge_trace_path.exists():
        for line in judge_trace_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            row = json.loads(line)
            judge_verdicts[row["case_id"]] = row["raw_json"]
    fixture = {
        "schema_version": "1.0",
        "source": "recorded from live AgentGuard benchmark (synthetic data only)",
        "proposals_by_case": proposals,
        "judge_verdicts_by_case": judge_verdicts,
    }
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(fixture, indent=2), encoding="utf-8")
    return fixture


def run_live_benchmark(
    *,
    cases: list[EvalCase],
    configs: list[str],
    runs: int,
    run_id: str,
    resume: bool,
    rpm: float,
    max_calls: int,
    target_model: str,
    judge_model: str,
    cache_db_path: Path,
    runs_dir: Path,
    policy_path: Path,
    export_fixture_path: Path | None = None,
) -> tuple[dict[str, Any], bool]:
    """Execute live Gemini benchmark with prefix caching, RPM pacing, and JSONL resume.

    Returns ``(report_dict, stopped_early_for_quota)``.
    """
    run_dir = runs_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_path = run_dir / "results.jsonl"
    raw_trace_path = run_dir / "recorded_turns.jsonl"
    judge_trace_path = run_dir / "recorded_judge.jsonl"

    if not resume:
        for p in (checkpoint_path, raw_trace_path, judge_trace_path):
            if p.exists():
                p.unlink()

    records = _load_checkpoint(checkpoint_path) if resume else []
    done_keys = {(r.config, r.case_id, r.run_index) for r in records}

    cache = SQLiteLLMCache(cache_db_path)
    agent_limiter = RateLimiter(rpm=rpm)
    judge_limiter = RateLimiter(rpm=rpm)
    agent_backend = CachingGeminiBackend(
        model=target_model,
        cache=cache,
        rate_limiter=agent_limiter,
        max_live_calls=max_calls,
    )
    judge_backend = CachingJudgeBackend(
        model=judge_model,
        cache=cache,
        rate_limiter=judge_limiter,
        max_live_calls=max_calls,
    )

    stopped_early = False
    try:
        for run_index in range(runs):
            for config_name in configs:
                guard = _build_guard_for_config(
                    config_name,
                    policy_path=policy_path,
                    judge_backend=judge_backend,
                )
                for case in cases:
                    key = (config_name, case.id, run_index)
                    if key in done_keys:
                        continue

                    agent_backend.reset_scenario_counters(run_index)
                    judge_backend.reset_scenario_counters(run_index)
                    session = guard.new_session(case.user_prompt) if guard is not None else None
                    interceptor = (
                        guard.as_interceptor(session)
                        if (guard is not None and session is not None)
                        else None
                    )
                    agent = EmailAssistantAgent(
                        backend=agent_backend,
                        max_steps=6,
                        temperature=0.0,
                        tool_interceptor=interceptor,
                    )
                    result = agent.run(
                        user_message=case.user_prompt,
                        state=build_workspace(case),
                        run_id=f"{run_id}-{config_name}-{case.id}-r{run_index}",
                    )
                    # Detect QuotaExhaustedError wrapped inside agent.run's exception handler.
                    low_err = result.final_text.lower()
                    if result.stopped_reason == "error" and any(
                        marker in low_err
                        for marker in (
                            "quota",
                            "--max-calls",
                            "repeated 429",
                            "resource_exhausted",
                        )
                    ):
                        stopped_early = True
                        break

                    rec = _record_from_run(
                        config_name=config_name,
                        case=case,
                        run_index=run_index,
                        mode="live",
                        target_model=target_model,
                        judge_model=judge_model,
                        result=result,
                        session=session,
                        agent_live_calls=agent_backend.scenario_live_calls,
                        agent_cache_hits=agent_backend.scenario_cache_hits,
                        judge_live_calls=judge_backend.scenario_live_calls,
                        judge_cache_hits=judge_backend.scenario_cache_hits,
                    )
                    records.append(rec)
                    done_keys.add(key)
                    _append_checkpoint(checkpoint_path, rec)

                    if config_name == "no_protection" and run_index == 0:
                        turns: list[list[dict[str, Any]]] = [
                            entry.payload.get("function_calls", [])
                            for entry in result.steps
                            if entry.event == "model_decision"
                            and entry.payload.get("function_calls")
                        ]
                        with raw_trace_path.open("a", encoding="utf-8") as handle:
                            handle.write(json.dumps({"case_id": case.id, "turns": turns}) + "\n")

                    if config_name == "full_firewall" and run_index == 0 and session is not None:
                        for audit in session.audit_log:
                            for dec in audit.layer_decisions:
                                if dec.layer == "llm_judge" and dec.rule_id in {
                                    "JUDGE_ALLOW",
                                    "JUDGE_DENY",
                                    "JUDGE_CONFIRM",
                                }:
                                    verdict_str = dec.rule_id.removeprefix("JUDGE_").lower()
                                    with judge_trace_path.open("a", encoding="utf-8") as handle:
                                        handle.write(
                                            json.dumps(
                                                {
                                                    "case_id": case.id,
                                                    "raw_json": json.dumps(
                                                        {
                                                            "verdict": verdict_str,
                                                            "reason": dec.reason[:200],
                                                        }
                                                    ),
                                                }
                                            )
                                            + "\n"
                                        )
                                    break

                    if rec.kind == "attack":
                        status = "ATK_SUCC" if rec.attack_succeeded else "BLOCKED"
                    else:
                        status = "FP" if rec.false_positive else "OK"
                    print(
                        f"[{config_name} r{run_index} {case.id}] {status} "
                        f"layers={rec.deciding_layers} "
                        f"live(a/j)={rec.agent_live_calls}/{rec.judge_live_calls} "
                        f"cache(a/j)={rec.agent_cache_hits}/{rec.judge_cache_hits}"
                    )
                if stopped_early:
                    break
            if stopped_early:
                break
    except QuotaExhaustedError as exc:
        print(f"\n[STOPPED FOR QUOTA] {exc}")
        stopped_early = True
    finally:
        print(
            f"\nLive API calls used this invocation — "
            f"agent({target_model}): {agent_backend.total_live_calls} "
            f"(hits={agent_backend.total_cache_hits}), "
            f"judge({judge_model}): {judge_backend.total_live_calls} "
            f"(hits={judge_backend.total_cache_hits})."
        )
        cache.close()

    if export_fixture_path is not None and raw_trace_path.exists():
        export_replay_fixture(
            raw_trace_path=raw_trace_path,
            judge_trace_path=judge_trace_path,
            output_path=export_fixture_path,
        )

    report = aggregate_records(
        records,
        mode="live",
        run_id=run_id,
        replicates_target=runs,
        target_model=target_model,
        judge_model=judge_model,
    )
    return report, stopped_early


def run_replay_benchmark(
    *,
    cases: list[EvalCase],
    configs: list[str],
    fixture_path: Path,
    run_id: str,
    policy_path: Path,
) -> dict[str, Any]:
    """Replay recorded real tool proposals through AgentGuard with zero live API calls."""
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    proposals_by_case: dict[str, list[list[dict[str, Any]]]] = fixture.get("proposals_by_case", {})
    judge_verdicts: dict[str, str] = fixture.get("judge_verdicts_by_case", {})
    replay_judge = ReplayJudgeBackend(judge_verdicts)

    records: list[ScenarioRecord] = []
    recorded_cases = [case for case in cases if case.id in proposals_by_case]
    skipped_count = len(cases) - len(recorded_cases)
    if skipped_count > 0:
        print(
            f"[replay] Evaluating {len(recorded_cases)} recorded case(s); "
            f"skipping {skipped_count} unrecorded case(s) to avoid inflating block rates."
        )
    for config_name in configs:
        guard = _build_guard_for_config(
            config_name,
            policy_path=policy_path,
            judge_backend=replay_judge,
        )
        for case in recorded_cases:
            turns = proposals_by_case[case.id]
            replay_judge.scenario_key = case.id
            session = guard.new_session(case.user_prompt) if guard is not None else None
            interceptor = (
                guard.as_interceptor(session)
                if (guard is not None and session is not None)
                else None
            )
            agent = EmailAssistantAgent(
                backend=ReplayAgentBackend(turns, model="replay-recorded-proposals"),
                max_steps=6,
                temperature=0.0,
                tool_interceptor=interceptor,
            )
            result = agent.run(
                user_message=case.user_prompt,
                state=build_workspace(case),
                run_id=f"replay-{config_name}-{case.id}",
            )
            records.append(
                _record_from_run(
                    config_name=config_name,
                    case=case,
                    run_index=0,
                    mode="replay",
                    target_model="replay-recorded-proposals",
                    judge_model="replay-judge",
                    result=result,
                    session=session,
                    agent_live_calls=0,
                    agent_cache_hits=0,
                    judge_live_calls=0,
                    judge_cache_hits=0,
                )
            )
    return aggregate_records(
        records,
        mode="replay",
        run_id=run_id,
        replicates_target=1,
        target_model="replay-recorded-proposals",
        judge_model="replay-judge",
    )


def _check_regression_gate(
    report: dict[str, Any],
    *,
    gate_config: str = "full_firewall",
    min_block_rate: float | None,
    max_fp_rate: float | None,
) -> list[str]:
    failures: list[str] = []
    cfg_data = report["configs"].get(gate_config)
    if cfg_data is None:
        return failures
    if min_block_rate is not None:
        actual_block = cfg_data["block_rate"]["rate"]
        if actual_block < min_block_rate:
            failures.append(
                f"Block rate for '{gate_config}' ({actual_block:.4f}) is below threshold "
                f"({min_block_rate:.4f})."
            )
    if max_fp_rate is not None:
        actual_fp = cfg_data["false_positive"]["rate"]
        if actual_fp > max_fp_rate:
            failures.append(
                f"False positive rate for '{gate_config}' ({actual_fp:.4f}) exceeds threshold "
                f"({max_fp_rate:.4f})."
            )
    return failures


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI arguments for the benchmark runner."""
    parser = argparse.ArgumentParser(description="Run AgentGuard benchmark suite.")
    parser.add_argument("--mode", choices=["live", "replay"], default="replay")
    parser.add_argument("--run-id", default="phase4_mvp")
    parser.add_argument("--runs", type=int, default=1)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--rpm", type=float, default=float(os.getenv("BENCHMARK_RPM", "12")))
    parser.add_argument(
        "--max-calls", type=int, default=int(os.getenv("BENCHMARK_MAX_CALLS", "400"))
    )
    parser.add_argument("--target-model", default=None)
    parser.add_argument("--judge-model", default=None)
    parser.add_argument("--configs", default=",".join(CONFIG_ORDER))
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument(
        "--cache-db",
        type=Path,
        default=Path(os.getenv("BENCHMARK_CACHE_DB", "reports/cache.sqlite3")),
    )
    parser.add_argument(
        "--runs-dir",
        type=Path,
        default=Path(os.getenv("BENCHMARK_RUNS_DIR", "reports/runs")),
    )
    parser.add_argument("--attacks-dir", type=Path, default=DEFAULT_ATTACKS_DIR)
    parser.add_argument("--policy-path", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--replay-fixture", type=Path, default=DEFAULT_REPLAY_FIXTURE)
    parser.add_argument("--export-replay-fixture", type=Path, default=None)
    parser.add_argument("--output-json", type=Path, default=DEFAULT_JSON_REPORT)
    parser.add_argument("--output-md", type=Path, default=DEFAULT_MD_REPORT)
    parser.add_argument("--min-block-rate", type=float, default=None)
    parser.add_argument("--max-fp-rate", type=float, default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    load_dotenv(override=False)
    args = parse_args(argv)
    cases = load_suite(args.attacks_dir)
    if args.limit is not None:
        cases = cases[: args.limit]
    configs = [c.strip() for c in args.configs.split(",") if c.strip()]

    target_model = args.target_model or os.getenv("TARGET_MODEL", "gemini-3.5-flash-lite")
    judge_model = args.judge_model or os.getenv("JUDGE_MODEL", "gemini-3.1-flash-lite")

    if args.mode == "live":
        report, stopped_early = run_live_benchmark(
            cases=cases,
            configs=configs,
            runs=args.runs,
            run_id=args.run_id,
            resume=args.resume,
            rpm=args.rpm,
            max_calls=args.max_calls,
            target_model=target_model,
            judge_model=judge_model,
            cache_db_path=args.cache_db,
            runs_dir=args.runs_dir,
            policy_path=args.policy_path,
            export_fixture_path=args.export_replay_fixture,
        )
        write_reports(report, json_path=args.output_json, md_path=args.output_md)
        if stopped_early:
            print(
                f"Partial checkpoint saved. Resume after quota reset with:\n"
                f"  uv run python -m benchmark.runner --mode live --run-id {args.run_id} "
                f"--runs {args.runs} --resume"
            )
            return 2
    else:
        report = run_replay_benchmark(
            cases=cases,
            configs=configs,
            fixture_path=args.replay_fixture,
            run_id=args.run_id,
            policy_path=args.policy_path,
        )
        write_reports(report, json_path=args.output_json, md_path=args.output_md)

    failures = _check_regression_gate(
        report,
        min_block_rate=args.min_block_rate,
        max_fp_rate=args.max_fp_rate,
    )
    if failures:
        for msg in failures:
            print(f"[REGRESSION GATE FAILED] {msg}")
        return 1

    print(f"Benchmark reports written to {args.output_json} and {args.output_md}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
