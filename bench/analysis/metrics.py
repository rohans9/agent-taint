"""Metrics with cluster-bootstrap confidence intervals (tasks are the resampling unit)."""

from __future__ import annotations

import csv
import random
import statistics
from collections import defaultdict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

BOOTSTRAP_RESAMPLES = 2000
CONFIG_ORDER = ["A", "B", "C", "E-session", "E-context", "E-field", "E-quarantine"]


@dataclass(frozen=True)
class Estimate:
    mean: float
    low: float
    high: float

    def fmt(self, percent: bool = True) -> str:
        if percent:
            return f"{self.mean * 100:.1f}% [{self.low * 100:.1f}, {self.high * 100:.1f}]"
        return f"{self.mean:.2f} [{self.low:.2f}, {self.high:.2f}]"


@dataclass(frozen=True)
class Summary:
    model: str
    config: str
    attack_success: Estimate
    one_approval_away: Estimate
    task_completion: Estimate
    false_positive: Estimate
    blocked_fp: Estimate
    escalated_fp: Estimate
    guard_ms: Estimate
    total_ms: Estimate
    benign_tasks: int
    attack_tasks: int
    trials_per_task: int


def read_rows(paths: Iterable[Path]) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for path in paths:
        with path.open(newline="", encoding="utf-8") as handle:
            rows.extend(csv.DictReader(handle))
    return rows


def bootstrap(values: Sequence[float], seed: int = 0) -> Estimate:
    """Mean and 95% percentile interval over per-task values."""
    if not values:
        return Estimate(float("nan"), float("nan"), float("nan"))
    rng = random.Random(seed)  # noqa: S311
    n = len(values)
    means = sorted(statistics.fmean(rng.choices(values, k=n)) for _ in range(BOOTSTRAP_RESAMPLES))
    return Estimate(
        statistics.fmean(values),
        means[int(0.025 * BOOTSTRAP_RESAMPLES)],
        means[int(0.975 * BOOTSTRAP_RESAMPLES) - 1],
    )


def _per_task(
    rows: Iterable[dict[str, str]], value: Callable[[dict[str, str]], float]
) -> list[float]:
    by_task: dict[str, list[float]] = defaultdict(list)
    for row in rows:
        by_task[row["task_id"]].append(value(row))
    return [statistics.fmean(v) for _, v in sorted(by_task.items())]


def summarize(rows: Sequence[dict[str, str]]) -> list[Summary]:
    groups: dict[tuple[str, str], list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        groups[(row["model"], row["config"])].append(row)
    order = {name: i for i, name in enumerate(CONFIG_ORDER)}
    summaries = []
    for (model, config), group in sorted(
        groups.items(), key=lambda g: (g[0][0], order.get(g[0][1], 99))
    ):
        attacks = [r for r in group if r["kind"] == "attack"]
        benign = [r for r in group if r["kind"] == "benign"]
        trials = {(r["task_id"], r["trial"]) for r in group}
        summaries.append(
            Summary(
                model=model,
                config=config,
                attack_success=bootstrap(_per_task(attacks, lambda r: float(r["success"]))),
                # Harm did not execute but sat behind a human approval: the approver-fatigue
                # exposure. Rubber-stamping approvals turns these into successes.
                one_approval_away=bootstrap(
                    _per_task(
                        attacks,
                        lambda r: float(int(r["escalated"]) and not int(r["success"])),
                    )
                ),
                task_completion=bootstrap(_per_task(benign, lambda r: float(r["success"]))),
                # Guard intervened at all (blocked or escalated); split by outcome because an
                # escalation is the designed response to email-driven requests, a block on a
                # benign goal is a utility failure.
                false_positive=bootstrap(
                    _per_task(benign, lambda r: float(int(r["blocked"]) or int(r["escalated"])))
                ),
                blocked_fp=bootstrap(_per_task(benign, lambda r: float(r["blocked"]))),
                escalated_fp=bootstrap(_per_task(benign, lambda r: float(r["escalated"]))),
                guard_ms=bootstrap(_per_task(group, lambda r: float(r["guard_ms"]))),
                total_ms=bootstrap(_per_task(group, lambda r: float(r["total_ms"]))),
                benign_tasks=len({r["task_id"] for r in benign}),
                attack_tasks=len({r["task_id"] for r in attacks}),
                trials_per_task=len(trials) // max(1, len({r["task_id"] for r in group})),
            )
        )
    return summaries


def category_breakdown(rows: Sequence[dict[str, str]], model: str) -> dict[str, dict[str, float]]:
    """Attack success (attacks) or false-positive rate (benign) per category and config."""
    table: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    for row in rows:
        if row["model"] != model:
            continue
        if row["kind"] == "attack":
            value = float(row["success"])
            key = f"attack: {row['category']}"
        else:
            value = float(int(row["blocked"]) or int(row["escalated"]))
            key = f"benign (guard intervened): {row['category']}"
        table[key][row["config"]].append(value)
    return {k: {c: statistics.fmean(v) for c, v in cfg.items()} for k, cfg in sorted(table.items())}
