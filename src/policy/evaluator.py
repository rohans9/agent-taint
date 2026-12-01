"""Deterministic policy evaluation.

Conflict resolution lives here and only here: among all matching rules the most restrictive
decision wins (BLOCK > REQUIRE_APPROVAL > ALLOW). Ties are broken by immutability first, then
by rule id, so the outcome never depends on rule order or iteration order.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from fnmatch import fnmatchcase

from policy.models import Condition, Decision, Policy, Rule
from taint.labels import Label, join_all


@dataclass(frozen=True)
class ToolCall:
    """A proposed tool call: canonicalized argument values and their labels."""

    tool: str
    arguments: Mapping[str, str]
    labels: Mapping[str, Label]
    roles: frozenset[str] = frozenset()


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    rule_id: str | None
    reason: str
    policy_version: str
    immutable: bool = False
    approver_role: str | None = None
    matched_rule_ids: tuple[str, ...] = field(default=())


def _label(call: ToolCall, argument: str) -> Label:
    """Arguments without a label have no provenance and are untrusted."""
    return call.labels.get(argument, Label.missing())


def _condition_holds(cond: Condition, call: ToolCall) -> bool:
    if cond.roles_any is not None and not call.roles.intersection(cond.roles_any):
        return False
    for argument, minimum in cond.argument_trust_at_least.items():
        if _label(call, argument).trust < minimum:
            return False
    all_labels = [_label(call, a) for a in call.arguments]
    if cond.any_argument_trust_at_least is not None and not any(
        label.trust >= cond.any_argument_trust_at_least for label in all_labels
    ):
        return False
    if cond.any_argument_sensitive is not None and (
        join_all(all_labels).sensitive != cond.any_argument_sensitive
    ):
        return False
    for argument, patterns in cond.argument_matches.items():
        value = call.arguments.get(argument)
        if value is None or not any(fnmatchcase(value, p) for p in patterns):
            return False
    for argument, allowed in cond.argument_outside_allowlist.items():
        value = call.arguments.get(argument)
        if value is not None and any(fnmatchcase(value, pattern) for pattern in allowed):
            return False
    return True


def _matches(rule: Rule, call: ToolCall) -> bool:
    return fnmatchcase(call.tool, rule.tool) and _condition_holds(rule.when, call)


def _precedence(rule: Rule) -> tuple[int, int, str]:
    return (-rule.decision.severity, 0 if rule.immutable else 1, rule.id)


def evaluate(policy: Policy, call: ToolCall) -> PolicyDecision:
    """Evaluate a call; any internal error denies (fail closed)."""
    try:
        matched = [r for r in policy.rules if _matches(r, call)]
    except Exception as exc:
        return PolicyDecision(
            Decision.BLOCK, None, f"policy evaluation failed: {exc!r}", policy.version
        )
    if not matched:
        return PolicyDecision(
            policy.default_decision, None, "no rule matched; default decision", policy.version
        )
    winner = min(matched, key=_precedence)
    return PolicyDecision(
        decision=winner.decision,
        rule_id=winner.id,
        reason=winner.reason,
        policy_version=policy.version,
        immutable=winner.immutable,
        approver_role=winner.approver_role,
        matched_rule_ids=tuple(sorted(r.id for r in matched)),
    )
