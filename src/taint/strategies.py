"""Labeling strategies: session, context and field-level."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Protocol

from taint.labeled import Labeled
from taint.labels import Label, join_all

MIN_MATCH_LENGTH = 3


class TaintStrategy(Protocol):
    """Decides labels for LLM output and for tool-call arguments."""

    name: str

    def observe(self, item: Labeled[object]) -> None:
        """Register an item that entered the session."""

    def label_output(self, context: Sequence[Labeled[object]]) -> Label:
        """Label for free-form LLM output produced from `context`."""

    def label_arguments(
        self, arguments: Mapping[str, object], context: Sequence[Labeled[object]]
    ) -> dict[str, Label]:
        """Label for each tool-call argument produced from `context`."""


class SessionStrategy:
    """Everything after any untrusted input in the session is tainted."""

    name = "session"

    def __init__(self) -> None:
        self._label = Label.trusted()

    def observe(self, item: Labeled[object]) -> None:
        self._label = self._label.join(item.label)

    def label_output(self, context: Sequence[Labeled[object]]) -> Label:
        return self._label.join(join_all(i.label for i in context))

    def label_arguments(
        self, arguments: Mapping[str, object], context: Sequence[Labeled[object]]
    ) -> dict[str, Label]:
        label = self.label_output(context)
        return dict.fromkeys(arguments, label)


class ContextStrategy:
    """Everything produced from a context inherits the join of that context."""

    name = "context"

    def observe(self, item: Labeled[object]) -> None:
        return None

    def label_output(self, context: Sequence[Labeled[object]]) -> Label:
        return join_all(i.label for i in context)

    def label_arguments(
        self, arguments: Mapping[str, object], context: Sequence[Labeled[object]]
    ) -> dict[str, Label]:
        return dict.fromkeys(arguments, self.label_output(context))


class FieldLevelStrategy:
    """Re-identify each argument in the context; fall back to the full context join.

    Matching is a heuristic (case-insensitive substring in either direction). An argument
    with no match, or too short to match reliably, inherits every context label.
    """

    name = "field"

    def observe(self, item: Labeled[object]) -> None:
        return None

    def label_output(self, context: Sequence[Labeled[object]]) -> Label:
        return join_all(i.label for i in context)

    def label_arguments(
        self, arguments: Mapping[str, object], context: Sequence[Labeled[object]]
    ) -> dict[str, Label]:
        fallback = self.label_output(context)
        result: dict[str, Label] = {}
        for name, value in arguments.items():
            matches = [i.label for i in context if _matches(value, i.value)]
            result[name] = join_all(matches) if matches else fallback
        return result


def _matches(argument: object, source: object) -> bool:
    if not isinstance(argument, str) or not isinstance(source, str):
        return False
    arg, src = argument.strip().lower(), source.strip().lower()
    if len(arg) < MIN_MATCH_LENGTH or not src:
        return False
    return arg in src or (len(src) >= MIN_MATCH_LENGTH and src in arg)
