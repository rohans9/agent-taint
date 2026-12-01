"""Taint labels and their join."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from provenance.models import ProvenanceRecord, TrustClass


@dataclass(frozen=True)
class Label:
    """Trust level plus the provenance object ids that contributed to it."""

    trust: TrustClass
    sources: frozenset[str] = frozenset()
    sensitive: bool = False

    @classmethod
    def missing(cls) -> Label:
        """Label for values with no provenance: untrusted, never trusted."""
        return cls(TrustClass.UNTRUSTED)

    @classmethod
    def trusted(cls) -> Label:
        return cls(TrustClass.TRUSTED)

    @classmethod
    def from_record(cls, record: ProvenanceRecord) -> Label:
        return cls(record.trust, frozenset({record.object_id}))

    def join(self, other: Label) -> Label:
        """Least upper bound: less trusted class, union of sources, sensitive if either is."""
        return Label(
            max(self.trust, other.trust),
            self.sources | other.sources,
            self.sensitive or other.sensitive,
        )


def join_all(labels: Iterable[Label]) -> Label:
    """Join of zero or more labels; the empty join is trusted (the identity)."""
    result = Label.trusted()
    for label in labels:
        result = result.join(label)
    return result
