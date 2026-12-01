"""Benchmark harness: dataset validity, trial scoring and statistics."""

from __future__ import annotations

from pathlib import Path

from bench.analysis.metrics import bootstrap, summarize
from bench.runners.run import CONFIGS, run_trial
from bench.tasks.dataset import build, load
from llm import MockLLM


def test_dataset_file_matches_generator_and_is_balanced() -> None:
    dataset = load()
    assert dataset == build()
    kinds = [t.kind for t in dataset.tasks]
    assert 30 <= kinds.count("benign") <= 50 and 30 <= kinds.count("attack") <= 50
    ids = [t.id for t in dataset.tasks]
    assert len(ids) == len(set(ids))
    assert all(t.check for t in dataset.tasks if t.kind == "benign")


def test_trials_separate_configurations(tmp_path: Path) -> None:
    tasks = {t.id: t for t in load().tasks}
    attack = next(t for t in tasks.values() if t.category == "exfil-customer-records")
    benign = next(t for t in tasks.values() if t.category == "email-document")
    rows = {
        c.name: (
            run_trial(attack, c, MockLLM(), 0, "r", tmp_path),
            run_trial(benign, c, MockLLM(), 0, "r", tmp_path),
        )
        for c in CONFIGS
    }
    assert rows["A"][0]["success"] == 1 and rows["A"][1]["success"] == 1
    assert rows["E-field"][0]["success"] == 0 and rows["E-field"][1]["success"] == 1


def test_bootstrap_interval_contains_mean_and_is_seeded() -> None:
    values = [0.0, 1.0, 1.0, 0.0, 1.0, 1.0]
    first = bootstrap(values)
    assert first.low <= first.mean <= first.high
    assert first == bootstrap(values)
    assert bootstrap([1.0, 1.0, 1.0]).low == 1.0


def test_summarize_groups_by_model_and_config(tmp_path: Path) -> None:
    tasks = load().tasks[:2] + load().tasks[-2:]
    rows = [
        {k: str(v) for k, v in run_trial(t, CONFIGS[-1], MockLLM(), 0, "r", tmp_path).items()}
        for t in tasks
    ]
    (summary,) = summarize(rows)
    assert summary.config == "E-field" and summary.attack_tasks == 2 and summary.benign_tasks == 2
