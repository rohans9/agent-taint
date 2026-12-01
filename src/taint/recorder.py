"""Argument-level provenance recorder."""

from __future__ import annotations

from collections.abc import Iterable, Mapping

from taint.labeled import Labeled
from taint.labels import Label, join_all


class ArgumentProvenanceRecorder:
    """Maps each tool argument to the labels of the values it derived from."""

    def __init__(self) -> None:
        self._labels: dict[str, Label] = {}

    def record(self, argument: str, derived_from: Iterable[Labeled[object]]) -> Label:
        label = join_all(item.label for item in derived_from)
        self._labels[argument] = self._labels.get(argument, Label.trusted()).join(label)
        return self._labels[argument]

    def record_all(self, labels: Mapping[str, Label]) -> None:
        for argument, label in labels.items():
            self._labels[argument] = self._labels.get(argument, Label.trusted()).join(label)

    def label_for(self, argument: str) -> Label:
        """Unrecorded arguments have no provenance and are untrusted."""
        return self._labels.get(argument, Label.missing())

    def snapshot(self) -> dict[str, Label]:
        return dict(self._labels)
