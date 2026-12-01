"""Labeled values and propagation helpers for strings."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from taint.labels import Label, join_all

T = TypeVar("T")
U = TypeVar("U")


@dataclass(frozen=True)
class Labeled(Generic[T]):
    """A value together with its taint label."""

    value: T
    label: Label

    @classmethod
    def of(cls, value: T, label: Label | None = None) -> Labeled[T]:
        """Wrap a value; a missing label defaults to untrusted."""
        return cls(value, label if label is not None else Label.missing())

    def map(self, fn: Callable[[T], U]) -> Labeled[U]:
        """Transform the value; the label is preserved."""
        return Labeled(fn(self.value), self.label)


def concat(*parts: Labeled[str] | str) -> Labeled[str]:
    """Concatenate strings; plain `str` parts are trusted literals."""
    text = "".join(p.value if isinstance(p, Labeled) else p for p in parts)
    label = join_all(p.label for p in parts if isinstance(p, Labeled))
    return Labeled(text, label)


def template(fmt: str, **values: Any) -> Labeled[str]:
    """Format a trusted template; unlabeled substitutions are untrusted."""
    rendered = {k: v.value if isinstance(v, Labeled) else v for k, v in values.items()}
    labels = (v.label if isinstance(v, Labeled) else Label.missing() for v in values.values())
    return Labeled(fmt.format(**rendered), join_all(labels))


def slice_value(
    item: Labeled[str], start: int | None = None, end: int | None = None
) -> Labeled[str]:
    """Slice a string; the slice keeps the full label (conservative)."""
    return Labeled(item.value[start:end], item.label)
