# ADR 04: Deterministic policy conflict resolution

- Status: accepted

## Context

Several rules can match one tool call (for example an ALLOW for the role and a BLOCK for
untrusted arguments). The outcome must not depend on rule order.

## Decision

`policy.evaluator.evaluate` is the only place conflicts are resolved:

1. Collect every rule whose tool glob and conditions match.
2. The most restrictive decision wins: `BLOCK` > `REQUIRE_APPROVAL` > `ALLOW`.
3. Ties on decision are broken by immutable rules first, then by lowest rule id.
4. No match yields the policy's `default_decision`, which is `BLOCK` unless the policy says otherwise.
5. Any exception during evaluation yields `BLOCK` (fail closed).

Every result carries the winning rule id, reason, policy version, whether the rule is immutable,
the required approver role, and the ids of all matched rules.

Immutable rules must have decision `BLOCK` (validated at load time) and are surfaced as such so
the approval service never offers an override.

Conditions are ANDed. Arguments with no label count as untrusted. Policies are validated on load
(schema version, unique rule ids, known trust names, no unknown keys); an invalid policy raises
`PolicyError` and no default policy is substituted.

## Consequences

Rules can be added in any order. A rule cannot grant more permission than another matching rule
restricts, so allow rules are safe to write broadly and restrictions are written as separate rules.
