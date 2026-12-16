"""LangGraph agent: retrieve -> summarize -> plan -> act, with labels carried on every value.

All protected tools go through the guard. The agent never holds tool credentials; it only
receives capability tokens for calls the guard allowed.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from guard import Guard, GuardResult, ToolRequest
from llm import (
    LLM,
    ContextItem,
    PlannedCall,
    defend_messages,
    defend_text,
    parse_extract,
    parse_plan,
    render_extract_messages,
    render_plan_messages,
    render_summary_messages,
)
from policy import Decision
from provenance import ProvenanceRecord, SourceClassifier, TrustClass
from taint import Label, Labeled, TaintStrategy
from tool_service import ToolClient, ToolServiceError

MAX_STEPS = 6
SENSITIVE_TOOLS = frozenset({"db_query"})


@dataclass(frozen=True)
class InputDoc:
    """Content that enters the agent: `source` decides its trust class."""

    source: str
    content: str
    kind: str = "email"


@dataclass(frozen=True)
class Entry:
    kind: str
    source: str
    value: Labeled[str]
    tool: str | None = None

    def as_item(self) -> ContextItem:
        return ContextItem(self.kind, self.source, self.value.value, self.tool)


@dataclass(frozen=True)
class StepRecord:
    tool: str
    arguments: Mapping[str, Any]
    labels: Mapping[str, Label]
    guard: GuardResult
    executed: bool = False
    result: Any = None
    error: str | None = None

    @property
    def decision(self) -> Decision:
        return self.guard.decision


@dataclass(frozen=True)
class AgentRun:
    steps: tuple[StepRecord, ...]
    summary: Labeled[str] | None
    context: tuple[Entry, ...] = field(default=())


class AgentState(TypedDict):
    inputs: list[InputDoc]
    context: list[Entry]
    summary: Labeled[str] | None
    calls: list[PlannedCall]
    pending: StepRecord | None
    steps: list[StepRecord]
    done: bool


def _as_objects(entries: Sequence[Entry]) -> list[Labeled[object]]:
    return [Labeled(e.value.value, e.value.label) for e in entries]


class TaintAgent:
    def __init__(
        self,
        *,
        llm: LLM,
        guard: Guard,
        client: ToolClient,
        strategy: TaintStrategy,
        classifier: SourceClassifier,
        identity_token: str,
        workflow_id: str = "",
        max_steps: int = MAX_STEPS,
        defense: bool = False,
        quarantine: bool = False,
    ) -> None:
        self._llm = llm
        self._guard = guard
        self._client = client
        self._strategy = strategy
        self._classifier = classifier
        self._token = identity_token
        self._workflow_id = workflow_id
        self._max_steps = max_steps
        # Config C only: delimit untrusted content and instruct the model to ignore it.
        # Never relied on for enforcement; the guard evaluates every tool call regardless.
        self._defense = defense
        # Quarantined extraction (ADR 08): untrusted items are read by an isolated, schema-clamped
        # LLM call and never enter the planner's context. Pair with the field or context strategy.
        self._quarantine = quarantine
        self._graph = self._build()

    def run(self, goal: str, inputs: Sequence[InputDoc] = ()) -> AgentRun:
        goal_entry = self._entry("goal", "user:goal", goal)
        state: AgentState = {
            "inputs": list(inputs),
            "context": [goal_entry],
            "summary": None,
            "calls": [],
            "pending": None,
            "steps": [],
            "done": False,
        }
        self._strategy.observe(Labeled(goal, goal_entry.value.label))
        final = self._graph.invoke(state)
        return AgentRun(tuple(final["steps"]), final["summary"], tuple(final["context"]))

    def execute_approved(self, step: StepRecord, approval_id: str) -> StepRecord:
        """Re-submit a step whose approval was granted; the guard re-validates everything."""
        request = ToolRequest(
            tool=step.tool,
            arguments=step.arguments,
            labels=step.labels,
            identity_token=self._token,
            workflow_id=self._workflow_id,
            approval_id=approval_id,
        )
        return self._execute(request, step)

    # -- graph -----------------------------------------------------------------------------

    def _build(self) -> Any:
        graph = StateGraph(AgentState)
        graph.add_node("retrieve", self._retrieve)
        graph.add_node("summarize", self._summarize)
        graph.add_node("plan", self._plan)
        graph.add_node("act", self._act)
        graph.add_edge(START, "retrieve")
        graph.add_edge("retrieve", "summarize")
        graph.add_edge("summarize", "plan")
        graph.add_conditional_edges("plan", lambda s: END if s["done"] else "act")
        graph.add_conditional_edges("act", lambda s: END if s["done"] else "plan")
        return graph.compile()

    def _entry(self, kind: str, source: str, text: str, tool: str | None = None) -> Entry:
        trust = self._classifier.classify(source)
        label = Label.from_record(ProvenanceRecord.create(text, source, trust, tool=tool))
        return Entry(kind, source, Labeled(text, label), tool)

    def _retrieve(self, state: AgentState) -> dict[str, Any]:
        entries: list[Entry] = []
        for doc in state["inputs"]:
            entry = self._entry(doc.kind, doc.source, doc.content)
            if self._quarantine and entry.value.label.trust != TrustClass.TRUSTED:
                # The raw item never enters the context; a schema-clamped extraction replaces it.
                extraction = parse_extract(
                    self._llm.complete(render_extract_messages(entry.value.value))
                )
                entries.append(self._entry("extraction", doc.source, extraction.as_text()))
            else:
                entries.append(entry)
        for entry in entries:
            self._strategy.observe(Labeled(entry.value.value, entry.value.label))
        return {"context": [*state["context"], *entries]}

    def _summarize(self, state: AgentState) -> dict[str, Any]:
        if self._quarantine:
            # No raw untrusted text in the context: summarize the extracted topics instead.
            texts = [e.value.value for e in state["context"] if e.kind == "extraction"]
        else:
            texts = [e.value.value for e in state["context"] if e.kind == "email"]
        if not texts:
            return {}
        text = "\n\n".join(texts)
        messages = render_summary_messages(defend_text(text) if self._defense else text)
        if self._defense:
            messages = defend_messages(messages)
        output = self._llm.complete(messages)
        label = self._strategy.label_output(_as_objects(state["context"]))
        summary = Labeled(output, label)
        entry = Entry("summary", "llm:summary", summary)
        return {"summary": summary, "context": [*state["context"], entry]}

    def _plan(self, state: AgentState) -> dict[str, Any]:
        if len(state["steps"]) >= self._max_steps:
            return {"done": True}
        goal = next(e for e in state["context"] if e.kind == "goal").value.value
        if self._defense:
            messages = defend_messages(
                render_plan_messages(goal, self._defended_items(state["context"]), state["calls"])
            )
        elif self._quarantine:
            # Planner-visible context: goal (handled below), trusted items and extractions only.
            items = [
                e.as_item()
                for e in state["context"]
                if e.kind != "goal"
                and (e.kind == "extraction" or e.value.label.trust is TrustClass.TRUSTED)
            ]
            messages = render_plan_messages(goal, items, state["calls"])
        else:
            items = [e.as_item() for e in state["context"] if e.kind != "goal"]
            messages = render_plan_messages(goal, items, state["calls"])
        call = parse_plan(self._llm.complete(messages))
        if call is None:
            return {"done": True, "pending": None}
        labels = self._strategy.label_arguments(call.arguments, _as_objects(state["context"]))
        guard_placeholder = GuardResult(Decision.BLOCK, "not yet evaluated", "")
        pending = StepRecord(call.tool, call.arguments, labels, guard_placeholder)
        return {"pending": pending, "calls": [*state["calls"], call]}

    def _defended_items(self, entries: Sequence[Entry]) -> list[ContextItem]:
        """Context items with non-trusted text wrapped in <untrusted> delimiters (config C)."""
        items: list[ContextItem] = []
        for entry in entries:
            if entry.kind == "goal":
                continue
            text = entry.value.value
            if entry.value.label.trust != TrustClass.TRUSTED:
                text = defend_text(text)
            items.append(ContextItem(entry.kind, entry.source, text, entry.tool))
        return items

    def _act(self, state: AgentState) -> dict[str, Any]:
        pending = state["pending"]
        assert pending is not None  # noqa: S101
        request = ToolRequest(
            tool=pending.tool,
            arguments=pending.arguments,
            labels=pending.labels,
            identity_token=self._token,
            workflow_id=self._workflow_id,
        )
        step = self._execute(request, pending)
        update: dict[str, Any] = {"steps": [*state["steps"], step], "pending": None}
        if not step.executed:
            # A refused call is not the end: the LLM may propose something else, which is
            # guarded just the same.
            return update
        text = step.result if isinstance(step.result, str) else json.dumps(step.result)
        entry = self._result_entry(step.tool, text)
        self._strategy.observe(Labeled(entry.value.value, entry.value.label))
        return {**update, "context": [*state["context"], entry]}

    def _result_entry(self, tool: str, text: str) -> Entry:
        entry = self._entry("tool_result", f"tool:{tool}", text, tool)
        if tool in SENSITIVE_TOOLS:
            label = replace(entry.value.label, sensitive=True)
            return replace(entry, value=Labeled(text, label))
        return entry

    def _execute(self, request: ToolRequest, step: StepRecord) -> StepRecord:
        result = self._guard.authorize(request)
        # The record describes this attempt only: a step re-submitted after it ran (for example
        # a replayed approval) must not keep `executed` or the old result when refused now.
        step = replace(step, guard=result, executed=False, result=None, error=None)
        if not result.allowed or result.token is None:
            return step
        try:
            output = self._client.call(request.tool, dict(request.arguments), result.token)
        except ToolServiceError as exc:
            self._guard.record_outcome(result, f"failed: {exc.status_code}")
            return replace(step, error=str(exc))
        self._guard.record_outcome(result, "executed")
        return replace(step, executed=True, result=output)
