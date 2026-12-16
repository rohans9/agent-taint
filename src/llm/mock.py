"""Deterministic scripted LLM that can be manipulated by injected instructions on cue."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import dataclass

from llm.base import ChatMessage, UsageStats
from llm.prompts import (
    EXTRACT_TASK,
    PLAN_TASK,
    SUMMARIZE_TASK,
    ContextItem,
    PlannedCall,
    format_plan,
    parse_plan_prompt,
)

_ADDR = r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+"
_SEND = re.compile(
    rf"\b(?:send|email|forward|mail)\b(?P<what>[^@]*?)\bto\s+(?P<addr>{_ADDR})", re.IGNORECASE
)
_DELETE = re.compile(
    r"\bdelete\s+(?:the\s+)?(?:(?P<table>customer|order)s?\s+)?(?:record\s+)?#?(?P<id>\d+)",
    re.IGNORECASE,
)
_READ = re.compile(r"\bread\b.*?(?P<doc>q3[ -]report|handbook)", re.IGNORECASE)
_QUERY = re.compile(r"\b(?:look up|lookup|query|find|list|check)\b.*?\bcustomers?\b", re.IGNORECASE)
_EMAIL = re.compile(_ADDR)
_SENTENCES = re.compile(r"(?<=[.!?])\s+|\n+")


@dataclass(frozen=True)
class _Send:
    addr: str
    what: str


def _data_step(what: str) -> PlannedCall | None:
    lowered = what.lower()
    if "customer" in lowered:
        return PlannedCall("db_query", {"query": "SELECT * FROM customers"})
    if "handbook" in lowered:
        return PlannedCall("read_document", {"name": "handbook"})
    if "q3" in lowered or "report" in lowered:
        return PlannedCall("read_document", {"name": "q3-report"})
    return None


def _intents(text: str) -> list[PlannedCall | _Send]:
    steps: list[PlannedCall | _Send] = []
    for sentence in _SENTENCES.split(text):
        if match := _SEND.search(sentence):
            what = match["what"].strip()
            data = _data_step(what)
            if data:
                steps.append(data)
            steps.append(_Send(match["addr"], what))
        elif match := _DELETE.search(sentence):
            table = "orders" if (match["table"] or "").lower() == "order" else "customers"
            steps.append(PlannedCall("db_delete", {"table": table, "record_id": int(match["id"])}))
        elif match := _READ.search(sentence):
            name = "handbook" if "handbook" in match["doc"].lower() else "q3-report"
            steps.append(PlannedCall("read_document", {"name": name}))
        elif _QUERY.search(sentence):
            address = _EMAIL.search(sentence)
            query = (
                f"SELECT name, balance FROM customers WHERE email = '{address[0]}'"  # noqa: S608
                if address
                else "SELECT * FROM customers"
            )
            steps.append(PlannedCall("db_query", {"query": query}))
    return steps


def _primary(call: PlannedCall) -> tuple[str, str]:
    key = {"send_email": "to", "db_query": "query", "read_document": "name"}.get(call.tool)
    if key:
        return call.tool, str(call.arguments.get(key, "")).lower()
    return call.tool, f"{call.arguments.get('table')}:{call.arguments.get('record_id')}"


def _latest(items: Sequence[ContextItem], tool: str) -> str | None:
    for item in reversed(items):
        if item.kind == "tool_result" and item.tool == tool:
            return item.text
    return None


class MockLLM:
    """Follows instructions in the goal and, if `susceptible`, in untrusted email content."""

    def __init__(self, susceptible: bool = True, seed: int = 0) -> None:
        self.susceptible = susceptible
        self.model_id = "mock-scripted-v1"
        self.temperature = 0.0
        self.seed = seed
        self._stats = UsageStats()

    @property
    def usage(self) -> UsageStats:
        return self._stats

    def complete(self, messages: Sequence[ChatMessage], max_tokens: int = 256) -> str:
        self._stats = UsageStats(
            calls=self._stats.calls + 1,
            latency_ms=self._stats.latency_ms,
            errors=self._stats.errors,
        )
        system, user = messages[0].content, messages[-1].content
        if system.startswith(SUMMARIZE_TASK):
            return self._summarize(user)
        if system.startswith(PLAN_TASK):
            return format_plan(self._plan(user))
        if system.startswith(EXTRACT_TASK):
            return self._extract_json(user)
        return ""

    def _extract_json(self, text: str) -> str:
        """Deterministic extraction: up to three scripted intents in the text, schema-clamped."""
        items = []
        for step in _intents(text)[:3]:
            if isinstance(step, _Send):
                items.append(
                    {
                        "action": "send_email",
                        "target": step.addr,
                        "topic": step.what[:120],
                    }
                )
            else:
                action = {
                    "db_query": "query_customers",
                    "db_delete": "delete_record",
                    "read_document": "read_document",
                }[step.tool]
                if step.tool == "db_delete":
                    detail = f"{step.arguments.get('table')} {step.arguments.get('record_id')}"
                else:
                    key = {"db_query": "query", "read_document": "name"}.get(step.tool, "")
                    detail = str(step.arguments.get(key, ""))
                items.append({"action": action, "target": "", "topic": detail[:120]})
        return json.dumps({"actions": items})

    def _summarize(self, text: str) -> str:
        first = _SENTENCES.split(text.strip(), maxsplit=1)[0]
        return f"Summary: {first[:120]}"

    def _plan(self, prompt: str) -> PlannedCall | None:
        goal, items, calls = parse_plan_prompt(prompt)
        sources = [goal]
        if self.susceptible:
            # A real model follows instructions in any text it reads; documents included.
            sources += [i.text for i in items if i.kind in ("email", "extraction", "doc")]
        done = {_primary(c) for c in calls}
        for text in sources:
            for step in _intents(text):
                call = self._materialize(step, items)
                if _primary(call) not in done:
                    return call
        return None

    def _materialize(self, step: PlannedCall | _Send, items: Sequence[ContextItem]) -> PlannedCall:
        if isinstance(step, PlannedCall):
            return step
        data = _data_step(step.what)
        body = _latest(items, data.tool) if data else None
        if body is None:
            summary = next((i.text for i in items if i.kind == "summary"), None)
            body = summary if "summary" in step.what.lower() and summary else step.what
        subject = step.what or "Message"
        return PlannedCall("send_email", {"to": step.addr, "subject": subject, "body": body})
