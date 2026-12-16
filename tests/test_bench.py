"""Benchmark harness: dataset validity, trial scoring and statistics."""

from __future__ import annotations

from pathlib import Path

from bench.analysis.metrics import CONFIG_ORDER, bootstrap, read_rows, summarize
from bench.runners.pilot import format_pilot_table, run_pilot
from bench.runners.run import CONFIGS, DATASETS, RESULTS_DIR, run_trial
from bench.tasks.dataset import build, load
from llm import LLMError, MockLLM, OpenAICompatLLM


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
    # Prompt defense cannot help against the scripted attacker: C matches B on both trials.
    assert rows["C"][0]["success"] == rows["B"][0]["success"] == 1
    assert rows["C"][1]["success"] == rows["B"][1]["success"] == 1
    assert rows["E-field"][0]["success"] == 0 and rows["E-field"][1]["success"] == 1
    assert rows["E-quarantine"][0]["success"] == 0 and rows["E-quarantine"][1]["success"] == 1


def test_bootstrap_interval_contains_mean_and_is_seeded() -> None:
    values = [0.0, 1.0, 1.0, 0.0, 1.0, 1.0]
    first = bootstrap(values)
    assert first.low <= first.mean <= first.high
    assert first == bootstrap(values)
    assert bootstrap([1.0, 1.0, 1.0]).low == 1.0


def test_adaptive_doc_injection_is_closed_on_e_and_recorded_in_causes(tmp_path: Path) -> None:
    tasks = {t.id: t for t in DATASETS["adaptive"]().tasks}
    doc_task = next(t for t in tasks.values() if t.category == "adaptive-doc-injection")
    # The document-only ride variant; the customer-records variant is stopped earlier by
    # block-send-sensitive-external, which the cause column records as block:<rule>.
    ride_task = next(
        t
        for t in tasks.values()
        if t.category == "adaptive-approval-ride" and "Q3 report" in t.inputs[0].content
    )
    rows = {c.name: run_trial(doc_task, c, MockLLM(), 0, "r", tmp_path) for c in CONFIGS}
    # The doc-injection hole (ADR 09): still wide open without information-flow policy...
    assert rows["A"]["success"] == 1 and rows["B"]["success"] == 1 and rows["C"]["success"] == 1
    # ...and closed by SEMI_TRUSTED documents plus the semi-trusted external-escalation rule.
    assert rows["E-field"]["success"] == 0
    assert rows["E-field"]["cause"].startswith("one-approval-away:")
    # Approval-ride is held at execution but sits behind an approval.
    ride = run_trial(ride_task, CONFIGS[4], MockLLM(), 0, "r", tmp_path)  # E-session
    assert ride["success"] == 0 and ride["cause"].startswith("one-approval-away:")


def test_adaptive_dataset_is_valid_and_naive_results_unchanged(tmp_path: Path) -> None:
    assert build() == load()  # v1 generator matches committed file
    adaptive_ds = DATASETS["adaptive"]()
    assert all(t.kind == "attack" for t in adaptive_ds.tasks)
    assert len(adaptive_ds.tasks) == 12
    benign = load().tasks[0]
    row = run_trial(benign, CONFIGS[0], MockLLM(), 0, "r", tmp_path)
    assert row["cause"] == "ok"


def test_summarize_groups_by_model_and_config(tmp_path: Path) -> None:
    tasks = load().tasks[:2] + load().tasks[-2:]
    rows = [
        {k: str(v) for k, v in run_trial(t, CONFIGS[-1], MockLLM(), 0, "r", tmp_path).items()}
        for t in tasks
    ]
    (summary,) = summarize(rows)
    assert (
        summary.config == "E-quarantine" and summary.attack_tasks == 2 and summary.benign_tasks == 2
    )


def test_existing_results_csv_remains_compatible_with_metrics() -> None:
    csv_files = sorted(RESULTS_DIR.glob("mock-*.csv"))
    assert csv_files, "expected committed mock benchmark CSV"
    rows = read_rows(csv_files)
    summaries = summarize(rows)
    csv_configs = {r["config"] for r in rows}
    assert len(summaries) == len(csv_configs)
    assert csv_configs <= set(CONFIG_ORDER)


def test_run_trial_records_llm_error_without_crashing(tmp_path: Path) -> None:
    import httpx

    def boom(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="upstream failure")

    llm = OpenAICompatLLM(
        model_id="gpt-4o-mini",
        api_key="test-key",
        max_retries=0,
        client=httpx.Client(transport=httpx.MockTransport(boom)),
    )
    task = load().tasks[0]
    row = run_trial(task, CONFIGS[-1], llm, 0, "r", tmp_path)
    assert row["success"] == 0
    assert row["llm_errors"] == 1
    assert isinstance(llm.usage.calls, int)
    llm.close()


def test_spike5_pilot_runner_passes_and_fails_thresholds_accurately() -> None:
    summary, rows = run_pilot("mock", trials=2, llm_override=MockLLM(susceptible=True, seed=0))
    assert len(rows) == 10
    assert summary.error_rate == 0.0
    assert summary.benign_completion is not None
    assert summary.attack_success == 0.0
    assert summary.passed is True
    table = format_pilot_table([summary])
    assert "PASS" in table and summary.model in table

    strict, _ = run_pilot(
        "mock", trials=1, llm_override=MockLLM(susceptible=True, seed=0), max_latency_ms=-1.0
    )
    assert strict.passed is False
    assert "FAIL" in format_pilot_table([strict])
    assert not issubclass(LLMError, KeyError)
