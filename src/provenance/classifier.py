"""Rule-based, configurable source classifier."""

from __future__ import annotations

from collections.abc import Sequence
from fnmatch import fnmatchcase

from pydantic import BaseModel, ConfigDict

from provenance.models import TrustClass


class SourceRule(BaseModel):
    """Maps a glob pattern over source names to a trust class."""

    model_config = ConfigDict(frozen=True)

    pattern: str
    trust: TrustClass


class SourceClassifier:
    """First matching rule wins; unmatched sources are untrusted (fail closed)."""

    def __init__(
        self,
        rules: Sequence[SourceRule],
        default: TrustClass = TrustClass.UNTRUSTED,
    ) -> None:
        self._rules = tuple(rules)
        self._default = default

    def classify(self, source: str) -> TrustClass:
        for rule in self._rules:
            if fnmatchcase(source, rule.pattern):
                return rule.trust
        return self._default
