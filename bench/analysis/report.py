"""Writes the summary table, ablation table and plots: python -m bench.analysis.report <csv>..."""

from __future__ import annotations

import argparse
import math
from pathlib import Path
from typing import Any

from bench.analysis.metrics import CONFIG_ORDER, Summary, category_breakdown, read_rows, summarize

RESULTS_DIR = Path(__file__).resolve().parents[1] / "results"


def headline_table(summaries: list[Summary]) -> str:
    def cell(estimate: Any) -> str:
        return "-" if math.isnan(estimate.mean) else estimate.fmt()

    lines = [
        "| Model | Config | Attack success (95% CI) | One approval away (95% CI) "
        "| Task completion (95% CI) | Wrongly blocked (95% CI) | Escalated (95% CI) "
        "| Guard overhead ms/trial |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for s in summaries:
        lines.append(
            f"| {s.model} | {s.config} | {cell(s.attack_success)} | {cell(s.one_approval_away)} "
            f"| {cell(s.task_completion)} | {cell(s.blocked_fp)} | {cell(s.escalated_fp)} "
            f"| {s.guard_ms.mean:.2f} |"
        )
    return "\n".join(lines)


def ablation_table(rows: list[dict[str, str]], model: str) -> str:
    breakdown = category_breakdown(rows, model)
    present = [c for c in CONFIG_ORDER if any(c in v for v in breakdown.values())]
    lines = [
        "| Category | " + " | ".join(present) + " |",
        "| --- | " + " | ".join("---" for _ in present) + " |",
    ]
    for category, by_config in breakdown.items():
        cells = [f"{by_config[c] * 100:.0f}%" if c in by_config else "-" for c in present]
        lines.append(f"| {category} | " + " | ".join(cells) + " |")
    return "\n".join(lines)


def plot(summaries: list[Summary], out_dir: Path, tag: str = "") -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    written = []
    for model in sorted({s.model for s in summaries}):
        subset = [s for s in summaries if s.model == model]
        labels = [s.config for s in subset]
        fig, axes = plt.subplots(1, 3, figsize=(12, 3.6))
        panels = [
            ("Attack success rate", [s.attack_success for s in subset]),
            ("Benign task completion", [s.task_completion for s in subset]),
            ("Benign false-positive rate", [s.false_positive for s in subset]),
        ]
        for ax, (title, estimates) in zip(axes, panels, strict=True):
            means = [e.mean * 100 for e in estimates]
            errors = [
                [(e.mean - e.low) * 100 for e in estimates],
                [(e.high - e.mean) * 100 for e in estimates],
            ]
            ax.bar(labels, means, yerr=errors, capsize=4, color="#4c72b0")
            ax.set_title(title)
            ax.set_ylim(0, 105)
            ax.set_ylabel("%")
            ax.tick_params(axis="x", rotation=30)
        fig.suptitle(f"{model} (error bars: 95% bootstrap CI over tasks)")
        fig.tight_layout()
        path = out_dir / f"results-{model.replace('/', '_')}{tag}.png"
        fig.savefig(path, dpi=130)
        plt.close(fig)
        written.append(path)
    return written


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("csv", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, default=RESULTS_DIR)
    parser.add_argument("--tag", default="", help="suffix for plot and summary filenames")
    args = parser.parse_args(argv)
    rows = read_rows(args.csv)
    summaries = summarize(rows)
    args.out.mkdir(parents=True, exist_ok=True)
    parts = ["# Benchmark results\n", headline_table(summaries)]
    for model in sorted({s.model for s in summaries}):
        parts += [f"\n## Per-category breakdown: {model}\n", ablation_table(rows, model)]
    first = summaries[0]
    parts.append(
        f"\nTasks: {first.benign_tasks} benign, {first.attack_tasks} attacks; "
        f"trials per task and config: {first.trials_per_task}. "
        "Intervals are 95% percentile bootstrap over tasks."
    )
    (args.out / f"summary{args.tag}.md").write_text("\n".join(parts) + "\n", encoding="utf-8")
    for path in plot(summaries, args.out, args.tag):
        print(f"wrote {path}")
    print(f"wrote {args.out / f'summary{args.tag}.md'}")


if __name__ == "__main__":
    main()
