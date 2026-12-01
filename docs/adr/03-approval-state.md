# ADR 03: Approval state machine and re-validation

- Status: accepted; implemented in `approval/service.py`

## Context

An approval is a decision made at one time and used at another. Anything that changes in between
is a time-of-check/time-of-use (TOCTOU) gap. The approval must authorize exactly one action,
once, under the rules and roles that held when it was granted.

## States

```
            create                submit                 grant
 (none) ──────────────▶ CREATED ───────────▶ PENDING ───────────▶ APPROVED
                           │                    │  │                  │
                           │ expire             │  │ deny             │ execute (re-validate)
                           ▼                    │  ▼                  ▼
                        EXPIRED ◀───────────────┘ DENIED     ┌── EXECUTED (terminal)
                           ▲                                  │
                           └──────────── expire ◀─────────────┤
                                                              └── VOID (terminal)
```

Terminal states: `EXECUTED`, `DENIED`, `EXPIRED`, `VOID`. No transition leaves a terminal state.

## Approval request binding

A request stores: action hash (tool + canonicalized arguments, see ADR 02), requesting user and
role, policy version and matched rule id, argument provenance references, approver role required,
expiry time, and a single-use marker.

## Checks at each transition

| Transition | Must hold |
| --- | --- |
| create | Policy decision for the action is `REQUIRE_APPROVAL` and the rule is not immutable. |
| grant | Approver has the required role; approver is not the requester (no self-approval); not expired; action hash matches the stored request. |
| execute | All of the following are re-checked **at execution time**, in one atomic step. If any fails the approval becomes `VOID`. |

Execute-time re-validation:

1. Approval state is `APPROVED` and it is not expired.
2. Recomputed action hash equals the approved action hash (action and arguments unchanged).
3. Current policy version equals the version at grant time, and re-evaluation still yields
   `REQUIRE_APPROVAL` (an immutable `BLOCK` introduced since voids it).
4. Requesting user still holds the role used at request time; approver still holds the approver role.
5. Single use: the approval is atomically moved `APPROVED` to `EXECUTED` before the tool runs. A
   second attempt finds a terminal state and is rejected.

## TOCTOU analysis

| Change between grant and execute | Result |
| --- | --- |
| Arguments or tool changed | Hash mismatch, `VOID` |
| Policy version changed | Version mismatch, `VOID` |
| Requester or approver role revoked | Role check fails, `VOID` |
| Approval expired | `EXPIRED` |
| Same approval replayed | Already `EXECUTED`, rejected |
| Concurrent execution attempts | Atomic compare-and-set on state; exactly one wins |
| Immutable rule added | Re-evaluation yields `BLOCK`, `VOID` |

The compare-and-set is a single SQL `UPDATE ... WHERE id = ? AND state = 'APPROVED'` (SQLite in Tier 1, Postgres later); zero rows returned means the call is denied. Execution failures after the
transition record the outcome but never return the approval to `APPROVED`.

## Approver display

Attacker-influenced text is shown to approvers only as escaped plain text or JSON, never rendered
as markdown or HTML, together with the action hash, argument provenance and policy reason.

## Consequences

No identified TOCTOU gap remains under these rules. Approval spoofing through truncation or social
engineering is mitigated, not eliminated (see limitations). Rate limiting is added with the
approval service.
