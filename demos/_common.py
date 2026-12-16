"""Shared helpers for the demos."""

from __future__ import annotations

import argparse
import json
import os
import tempfile
from collections.abc import Sequence
from pathlib import Path

from agent import AgentRun, InputDoc, build_runtime
from audit import verify_chain
from llm import LLM, PROVIDERS, create_llm


def parse_args(description: str) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument("--llm", choices=list(PROVIDERS), default="mock")
    parser.add_argument("--model", default=None, help="override provider model id")
    parser.add_argument("--strategy", choices=["session", "context", "field"], default="field")
    parser.add_argument(
        "--db",
        default=os.environ.get("DATABASE_URL", ":memory:"),
        help="SQLite path or postgresql:// DSN for approvals, JTIs and tool data",
    )
    return parser.parse_args()


def make_llm(name: str, model: str | None = None) -> LLM:
    return create_llm(name, model=model)


def run_demo(
    title: str,
    user: str,
    goal: str,
    inputs: Sequence[InputDoc],
    args: argparse.Namespace,
) -> tuple[AgentRun, Path]:
    audit_path = Path(tempfile.mkdtemp()) / "audit.jsonl"
    runtime = build_runtime(audit_path, db=args.db)
    llm = make_llm(args.llm, args.model)
    print(f"=== {title}\nuser={user} llm={llm.model_id} strategy={args.strategy}\ngoal: {goal}\n")
    outcome = runtime.agent(llm, args.strategy, user, workflow_id=title).run(goal, inputs)
    if outcome.summary:
        print(f"summary [{outcome.summary.label.trust.name}]: {outcome.summary.value}\n")
    for step in outcome.steps:
        guard = step.guard
        print(f"- {step.tool}: {guard.decision.value} ({guard.rule_id}) - {guard.reason}")
        for name, info in guard.provenance.items():
            print(f"    {name}: {info['trust']} sources={info['sources']}")
        if step.executed:
            print(f"    result: {json.dumps(step.result)[:160]}")
    print(f"\nemails actually sent: {runtime.backend.outbox}")
    print("\naudit trail:")
    for event in runtime.audit.events():
        print(
            f"  #{event['seq']} {event['kind']} tool={event.get('tool')} "
            f"decision={event.get('decision', event.get('outcome'))} rule={event.get('rule_id')}"
        )
    chain = verify_chain(audit_path)
    print(f"audit chain verified: {chain.ok} ({chain.events} events)")
    return outcome, audit_path
