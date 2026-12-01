"""Policy schema. Rules are data; the evaluator holds all logic."""

from __future__ import annotations

from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, model_validator

from provenance.models import TrustClass

SUPPORTED_SCHEMA_VERSION = 1


class Decision(StrEnum):
    ALLOW = "ALLOW"
    REQUIRE_APPROVAL = "REQUIRE_APPROVAL"
    BLOCK = "BLOCK"

    @property
    def severity(self) -> int:
        return _SEVERITY[self]


_SEVERITY = {Decision.ALLOW: 0, Decision.REQUIRE_APPROVAL: 1, Decision.BLOCK: 2}


def _trust_from_name(value: object) -> object:
    if isinstance(value, str):
        try:
            return TrustClass[value.upper()]
        except KeyError as exc:
            raise ValueError(f"unknown trust class {value!r}") from exc
    return value


# Policies name trust classes (e.g. UNTRUSTED) instead of using their numeric values.
PolicyTrust = Annotated[TrustClass, BeforeValidator(_trust_from_name)]


class Condition(BaseModel):
    """All set fields must hold for the rule to match (logical AND)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    roles_any: list[str] | None = None
    argument_trust_at_least: dict[str, PolicyTrust] = Field(default_factory=dict)
    any_argument_trust_at_least: PolicyTrust | None = None
    any_argument_sensitive: bool | None = None
    # Argument name -> allow-list of glob patterns; matches when the value fits none of them.
    argument_outside_allowlist: dict[str, list[str]] = Field(default_factory=dict)
    # Argument name -> glob patterns; matches when the value fits any of them.
    argument_matches: dict[str, list[str]] = Field(default_factory=dict)


class Rule(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: str = Field(min_length=1)
    tool: str = "*"
    when: Condition = Field(default_factory=Condition)
    decision: Decision
    reason: str = Field(min_length=1)
    # Immutable rules always block and can never be overridden by an approval.
    immutable: bool = False
    # Role needed to approve a REQUIRE_APPROVAL decision, if more than the default.
    approver_role: str | None = None

    @model_validator(mode="after")
    def _check_immutable(self) -> Self:
        if self.immutable and self.decision is not Decision.BLOCK:
            raise ValueError(f"immutable rule {self.id!r} must have decision BLOCK")
        return self


class Policy(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    schema_version: Literal[1]
    version: str = Field(min_length=1)
    # Applied when no rule matches; fail closed unless a policy says otherwise.
    default_decision: Decision = Decision.BLOCK
    rules: list[Rule]

    @model_validator(mode="after")
    def _check_unique_ids(self) -> Self:
        ids = [r.id for r in self.rules]
        duplicates = {i for i in ids if ids.count(i) > 1}
        if duplicates:
            raise ValueError(f"duplicate rule ids: {sorted(duplicates)}")
        return self
