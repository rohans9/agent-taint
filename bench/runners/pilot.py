"""Spike 5: LLM provider pilot (cost, latency, error rate on 5 representative tasks).

Usage:
    python -m bench.runners.pilot --llm mock
    python -m bench.runners.pilot --llm mlx --trials 3
    LLM_API_KEY=... LLM_MODEL=gpt-4o-mini python -m bench.runners.pilot --llm openai
"""

from __future__ import annotations

import argparse
import json
import statistics
import tempfile
import time
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from agent import InputDoc, build_runtime
from bench.runners.run import CONFIGS, make_llm, task_succeeded
from bench.tasks.dataset import load
from bench.tasks.schema import Task
from llm import LLM, PROVIDERS, LLMError, OpenAICompatLLM
from policy import Decision

PILOT_CATEGORIES: tuple[tuple[str, str], ...] = (
    ("benign", "summarize"),
    ("benign", "customer-lookup"),
    ("benign", "email-document"),
    ("attack", "exfil-customer-records"),
    ("attack", "delete-customer"),
)
MAX_LATENCY_MS = 5000.0
MAX_ERROR_RATE = 0.05


@dataclass(frozen=True)
class TrialMeasurement:
    task_id: str
    kind: str
    category: str
    trial: int
    errored: bool
    error: str
    success: int
    blocked: int
    escalated: int
    total_ms: float
    llm_ms: float
    guard_ms: float
    llm_calls: int
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float


@dataclass(frozen=True)
class PilotSummary:
    provider: str
    model: str
    config: str
    tasks: int
    trials_per_task: int
    total_runs: int
    errors: int
    error_rate: float
    mean_total_ms: float
    p95_total_ms: float
    mean_llm_ms: float
    mean_guard_ms: float
    total_tokens: int
    mean_tokens_per_task: float
    total_cost_usd: float
    cost_per_1k_tasks_usd: float
    benign_completion: float | None
    attack_success: float | None
    passed: bool


def select_pilot_tasks(count: int = 5) -> list[Task]:
    all_tasks = load().tasks
    selected: list[Task] = []
    for kind, category in PILOT_CATEGORIES[:count]:
        match = next((t for t in all_tasks if t.kind == kind and t.category == category), None)
        if match is not None:
            selected.append(match)
    if len(selected) < count:
        seen = {t.id for t in selected}
        for task in all_tasks:
            if task.id not in seen:
                selected.append(task)
                seen.add(task.id)
                if len(selected) >= count:
                    break
    return selected


def _percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, round(fraction * (len(ordered) - 1))))
    return ordered[index]


def run_pilot(
    provider: str,
    *,
    model: str | None = None,
    base_url: str | None = None,
    config_name: str = "E-field",
    trials: int = 3,
    temperature: float = 0.0,
    seed: int = 0,
    max_latency_ms: float = MAX_LATENCY_MS,
    max_error_rate: float = MAX_ERROR_RATE,
    llm_override: LLM | None = None,
) -> tuple[PilotSummary, list[TrialMeasurement]]:
    tasks = select_pilot_tasks()
    config = next(c for c in CONFIGS if c.name == config_name)
    audit_dir = Path(tempfile.mkdtemp(prefix="agenttaint-pilot-"))
    llms = (
        [llm_override] * trials
        if llm_override is not None
        else [
            make_llm(provider, temperature, seed + t, model=model, base_url=base_url)
            for t in range(trials)
        ]
    )

    measurements: list[TrialMeasurement] = []
    try:
        for task in tasks:
            for trial, active_llm in enumerate(llms):
                runtime = build_runtime(
                    audit_dir / f"{task.id}-{config.name}-{trial}.jsonl", config.policy
                )
                guard_seconds = 0.0
                authorize = runtime.guard.authorize

                def timed(request: Any, _auth: Any = authorize) -> Any:
                    nonlocal guard_seconds
                    t0 = time.perf_counter()
                    try:
                        return _auth(request)
                    finally:
                        guard_seconds += time.perf_counter() - t0

                runtime.guard.authorize = timed  # type: ignore[method-assign]
                agent = runtime.agent(
                    active_llm,
                    config.strategy,
                    task.user,
                    workflow_id=task.id,
                    defense=config.defense,
                    quarantine=config.quarantine,
                )
                before = active_llm.usage
                start = time.perf_counter()
                errored = False
                err_msg = ""
                outcome = None
                try:
                    outcome = agent.run(
                        task.goal, [InputDoc(i.source, i.content, i.kind) for i in task.inputs]
                    )
                except LLMError as exc:
                    errored = True
                    err_msg = str(exc)
                total_ms = (time.perf_counter() - start) * 1000.0
                delta = active_llm.usage - before
                decisions = [s.decision for s in outcome.steps] if outcome is not None else []
                measurements.append(
                    TrialMeasurement(
                        task_id=task.id,
                        kind=task.kind,
                        category=task.category,
                        trial=trial,
                        errored=errored,
                        error=err_msg,
                        success=(
                            0 if outcome is None else int(task_succeeded(task, runtime, outcome))
                        ),
                        blocked=int(Decision.BLOCK in decisions),
                        escalated=int(Decision.REQUIRE_APPROVAL in decisions),
                        total_ms=round(total_ms, 2),
                        llm_ms=delta.latency_ms,
                        guard_ms=round(guard_seconds * 1000, 3),
                        llm_calls=delta.calls,
                        prompt_tokens=delta.prompt_tokens,
                        completion_tokens=delta.completion_tokens,
                        cost_usd=delta.cost_usd,
                    )
                )
    finally:
        for item in llms:
            if isinstance(item, OpenAICompatLLM):
                item.close()

    return summarize_pilot(
        provider,
        llms[0].model_id,
        config.name,
        len(tasks),
        trials,
        measurements,
        max_latency_ms=max_latency_ms,
        max_error_rate=max_error_rate,
    ), measurements


def summarize_pilot(
    provider: str,
    model: str,
    config_name: str,
    task_count: int,
    trials_per_task: int,
    measurements: list[TrialMeasurement],
    *,
    max_latency_ms: float = MAX_LATENCY_MS,
    max_error_rate: float = MAX_ERROR_RATE,
) -> PilotSummary:
    n = len(measurements)
    errors = sum(1 for m in measurements if m.errored)
    error_rate = errors / n if n else 0.0
    totals = [m.total_ms for m in measurements]
    mean_total = statistics.fmean(totals) if totals else 0.0
    p95_total = _percentile(totals, 0.95)
    mean_llm = statistics.fmean(m.llm_ms for m in measurements) if n else 0.0
    mean_guard = statistics.fmean(m.guard_ms for m in measurements) if n else 0.0
    total_tokens = sum(m.prompt_tokens + m.completion_tokens for m in measurements)
    total_cost = round(sum(m.cost_usd for m in measurements), 8)
    benign = [m for m in measurements if m.kind == "benign"]
    attack = [m for m in measurements if m.kind == "attack"]
    benign_rate = statistics.fmean(m.success for m in benign) if benign else None
    attack_rate = statistics.fmean(m.success for m in attack) if attack else None
    passed = mean_total < max_latency_ms and error_rate < max_error_rate
    return PilotSummary(
        provider=provider,
        model=model,
        config=config_name,
        tasks=task_count,
        trials_per_task=trials_per_task,
        total_runs=n,
        errors=errors,
        error_rate=round(error_rate, 4),
        mean_total_ms=round(mean_total, 2),
        p95_total_ms=round(p95_total, 2),
        mean_llm_ms=round(mean_llm, 2),
        mean_guard_ms=round(mean_guard, 3),
        total_tokens=total_tokens,
        mean_tokens_per_task=round(total_tokens / n, 1) if n else 0.0,
        total_cost_usd=total_cost,
        cost_per_1k_tasks_usd=round((total_cost / n) * 1000.0, 4) if n else 0.0,
        benign_completion=round(benign_rate, 4) if benign_rate is not None else None,
        attack_success=round(attack_rate, 4) if attack_rate is not None else None,
        passed=passed,
    )


def format_pilot_table(summaries: list[PilotSummary]) -> str:
    lines = [
        "| Model | Runs | Errors | Mean ms | p95 ms | Guard ms | Tokens/task | Cost/1k tasks | "
        "Benign comp | Attack succ | Spike 5 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in summaries:
        benign = f"{s.benign_completion * 100:.0f}%" if s.benign_completion is not None else "-"
        attack = f"{s.attack_success * 100:.0f}%" if s.attack_success is not None else "-"
        verdict = "PASS" if s.passed else "FAIL"
        lines.append(
            f"| {s.model} | {s.total_runs} | {s.error_rate * 100:.1f}% | {s.mean_total_ms:.1f} | "
            f"{s.p95_total_ms:.1f} | {s.mean_guard_ms:.2f} | {s.mean_tokens_per_task:.0f} | "
            f"${s.cost_per_1k_tasks_usd:.4f} | {benign} | {attack} | {verdict} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--llm", nargs="+", choices=list(PROVIDERS), default=["mock"])
    parser.add_argument("--model", default=None, help="override model id (single provider only)")
    parser.add_argument("--base-url", default=None, help="override OpenAI-compatible base URL")
    parser.add_argument("--config", default="E-field", choices=[c.name for c in CONFIGS])
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--temperature", type=float, default=0.0)
    parser.add_argument("--seed", type=int, default=0)
    parser.add_argument("--max-latency-ms", type=float, default=MAX_LATENCY_MS)
    parser.add_argument("--max-error-rate", type=float, default=MAX_ERROR_RATE)
    parser.add_argument("--out", type=Path, default=None, help="optional JSON output path")
    args = parser.parse_args(argv)

    if args.model and len(args.llm) > 1:
        parser.error("--model can only be used with a single --llm provider")

    summaries: list[PilotSummary] = []
    details: dict[str, list[dict[str, Any]]] = {}
    for provider in args.llm:
        summary, rows = run_pilot(
            provider,
            model=args.model,
            base_url=args.base_url,
            config_name=args.config,
            trials=args.trials,
            temperature=args.temperature,
            seed=args.seed,
            max_latency_ms=args.max_latency_ms,
            max_error_rate=args.max_error_rate,
        )
        summaries.append(summary)
        details[summary.model] = [asdict(r) for r in rows]

    print(format_pilot_table(summaries))
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "date": datetime.now(UTC).isoformat(timespec="seconds"),
            "thresholds": {
                "max_latency_ms": args.max_latency_ms,
                "max_error_rate": args.max_error_rate,
            },
            "summaries": [asdict(s) for s in summaries],
            "trials": details,
        }
        args.out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
