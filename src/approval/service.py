"""Approval workflow state machine (see docs/adr/03-approval-state.md).

CREATED -> PENDING -> APPROVED -> EXECUTED, with DENIED, EXPIRED and VOID as other terminal
states. Every transition is a compare-and-set on the stored state under one lock, and execution
re-validates the action, policy, roles and expiry before atomically moving APPROVED to EXECUTED.
"""

from __future__ import annotations

import json
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from enum import StrEnum
from typing import Any
from uuid import uuid4

from db import Database
from iam.identity import Identity, RoleDirectory
from policy.evaluator import PolicyDecision
from policy.models import Decision

DEFAULT_APPROVER_ROLE = "manager"
DEFAULT_TTL_SECONDS = 900


class ApprovalState(StrEnum):
    CREATED = "CREATED"
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    DENIED = "DENIED"
    EXPIRED = "EXPIRED"
    EXECUTED = "EXECUTED"
    VOID = "VOID"


TERMINAL = frozenset(
    {ApprovalState.DENIED, ApprovalState.EXPIRED, ApprovalState.EXECUTED, ApprovalState.VOID}
)


class ApprovalError(Exception):
    """An illegal transition or failed check; the approval state is unchanged unless voided."""


@dataclass(frozen=True)
class ApprovalRecord:
    id: str
    state: ApprovalState
    requester: str
    requester_roles: frozenset[str]
    tool: str
    action_hash: str
    arguments: Mapping[str, str]
    provenance: Mapping[str, Any]
    policy_version: str
    rule_id: str | None
    reason: str
    approver_role: str
    approver: str | None
    created_at: float
    expires_at: float


@dataclass(frozen=True)
class RedeemResult:
    ok: bool
    reason: str
    state: ApprovalState


_COLUMNS = (
    "id, state, requester, requester_roles, tool, action_hash, arguments, provenance, "
    "policy_version, rule_id, reason, approver_role, approver, created_at, expires_at"
)


def _record(row: tuple[Any, ...]) -> ApprovalRecord:
    return ApprovalRecord(
        id=row[0],
        state=ApprovalState(row[1]),
        requester=row[2],
        requester_roles=frozenset(json.loads(row[3])),
        tool=row[4],
        action_hash=row[5],
        arguments=json.loads(row[6]),
        provenance=json.loads(row[7]),
        policy_version=row[8],
        rule_id=row[9],
        reason=row[10],
        approver_role=row[11],
        approver=row[12],
        created_at=row[13],
        expires_at=row[14],
    )


def _escaped_json(data: object) -> str:
    """JSON with markup characters escaped, so it is inert text in any renderer."""
    text = json.dumps(data, indent=2, sort_keys=True, ensure_ascii=True)
    for char, escape in (("<", "\\u003c"), (">", "\\u003e"), ("&", "\\u0026")):
        text = text.replace(char, escape)
    return text


class ApprovalService:
    def __init__(
        self,
        directory: RoleDirectory,
        path: str = ":memory:",
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._directory = directory
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = threading.RLock()
        # `path` is an SQLite file/:memory: or a postgresql:// DSN (see src/db).
        self._db = Database(path)
        with self._db.transaction():
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS approvals ("
                "id TEXT PRIMARY KEY, state TEXT NOT NULL, requester TEXT NOT NULL, "
                "requester_roles TEXT NOT NULL, tool TEXT NOT NULL, action_hash TEXT NOT NULL, "
                "arguments TEXT NOT NULL, provenance TEXT NOT NULL, policy_version TEXT NOT NULL, "
                "rule_id TEXT, reason TEXT NOT NULL, approver_role TEXT NOT NULL, approver TEXT, "
                "created_at REAL NOT NULL, expires_at REAL NOT NULL)"
            )

    def close(self) -> None:
        self._db.close()

    # -- queries ---------------------------------------------------------------------------

    def get(self, approval_id: str) -> ApprovalRecord:
        with self._lock:
            return self._load(approval_id)

    def select(self, *states: ApprovalState) -> list[ApprovalRecord]:
        """Approvals in the given states (all of them when none are given), newest first."""
        query = f"SELECT {_COLUMNS} FROM approvals"  # noqa: S608
        params: tuple[Any, ...] = ()
        if states:
            query += f" WHERE state IN ({', '.join('?' * len(states))})"
            params = tuple(state.value for state in states)
        rows = self._db.execute(query + " ORDER BY created_at DESC", params).fetchall()
        return [_record(row) for row in rows]

    def render_for_approver(self, approval_id: str) -> str:
        """Action, argument provenance and policy reason as escaped JSON text."""
        record = self.get(approval_id)
        return _escaped_json(
            {
                "approval_id": record.id,
                "state": record.state.value,
                "requester": record.requester,
                "tool": record.tool,
                "action_hash": record.action_hash,
                "arguments": dict(record.arguments),
                "argument_provenance": dict(record.provenance),
                "policy_version": record.policy_version,
                "rule_id": record.rule_id,
                "policy_reason": record.reason,
                "approver_role_required": record.approver_role,
                "expires_at": record.expires_at,
            }
        )

    # -- transitions -----------------------------------------------------------------------

    def create(
        self,
        *,
        identity: Identity,
        tool: str,
        action_hash: str,
        arguments: Mapping[str, str],
        provenance: Mapping[str, Any],
        decision: PolicyDecision,
    ) -> str:
        if decision.decision is not Decision.REQUIRE_APPROVAL or decision.immutable:
            raise ApprovalError("only a non-immutable REQUIRE_APPROVAL decision can be approved")
        now = self._clock()
        approval_id = uuid4().hex
        with self._db.transaction():
            self._db.execute(
                f"INSERT INTO approvals ({_COLUMNS}) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",  # noqa: S608
                (
                    approval_id,
                    ApprovalState.CREATED.value,
                    identity.user_id,
                    json.dumps(sorted(identity.roles)),
                    tool,
                    action_hash,
                    json.dumps(dict(arguments), sort_keys=True),
                    json.dumps(dict(provenance), sort_keys=True),
                    decision.policy_version,
                    decision.rule_id,
                    decision.reason,
                    decision.approver_role or DEFAULT_APPROVER_ROLE,
                    None,
                    now,
                    now + self._ttl,
                ),
            )
        return approval_id

    def submit(self, approval_id: str, user_id: str) -> None:
        with self._lock:
            record = self._expire_if_due(self._load(approval_id))
            if record.requester != user_id:
                raise ApprovalError("only the requester can submit")
            self._transition(record, ApprovalState.CREATED, ApprovalState.PENDING)

    def grant(self, approval_id: str, approver: Identity, action_hash: str) -> None:
        with self._lock:
            record = self._expire_if_due(self._load(approval_id))
            self._check_decider(record, approver)
            if action_hash != record.action_hash:
                raise ApprovalError("action hash does not match the request")
            self._transition(
                record, ApprovalState.PENDING, ApprovalState.APPROVED, approver.user_id
            )

    def deny(self, approval_id: str, approver: Identity) -> None:
        with self._lock:
            record = self._expire_if_due(self._load(approval_id))
            self._check_decider(record, approver)
            self._transition(record, ApprovalState.PENDING, ApprovalState.DENIED, approver.user_id)

    def redeem(
        self,
        approval_id: str,
        *,
        user_id: str,
        action_hash: str,
        decision: PolicyDecision,
    ) -> RedeemResult:
        """Re-validate everything and consume the approval, or void it."""
        with self._lock:
            record = self._expire_if_due(self._load(approval_id))
            if record.requester != user_id:
                return RedeemResult(False, "approval belongs to another user", record.state)
            if record.state is not ApprovalState.APPROVED:
                return RedeemResult(False, f"approval is {record.state.value}", record.state)
            failure = self._revalidate(record, action_hash, decision)
            if failure is not None:
                self._transition(record, ApprovalState.APPROVED, ApprovalState.VOID)
                return RedeemResult(False, failure, ApprovalState.VOID)
            self._transition(record, ApprovalState.APPROVED, ApprovalState.EXECUTED)
            return RedeemResult(True, "approval consumed", ApprovalState.EXECUTED)

    def void(self, approval_id: str) -> None:
        """Void a live approval whose action is no longer permitted at all."""
        with self._lock:
            record = self._load(approval_id)
            if record.state not in TERMINAL:
                self._set_state(record.id, record.state, ApprovalState.VOID)

    # -- internals -------------------------------------------------------------------------

    def _revalidate(
        self, record: ApprovalRecord, action_hash: str, decision: PolicyDecision
    ) -> str | None:
        if action_hash != record.action_hash:
            return "action or arguments changed"
        if decision.policy_version != record.policy_version:
            return "policy version changed"
        if decision.decision is not Decision.REQUIRE_APPROVAL or decision.immutable:
            return "policy no longer permits approval"
        if decision.rule_id != record.rule_id:
            return "matching rule changed"
        if not record.requester_roles <= self._directory.roles_of(record.requester):
            return "requester role changed"
        if record.approver is None or record.approver_role not in self._directory.roles_of(
            record.approver
        ):
            return "approver role changed"
        return None

    def _check_decider(self, record: ApprovalRecord, approver: Identity) -> None:
        if approver.user_id == record.requester:
            raise ApprovalError("self-approval is not allowed")
        if record.approver_role not in approver.roles:
            raise ApprovalError(f"approver needs role {record.approver_role!r}")

    def _load(self, approval_id: str) -> ApprovalRecord:
        row = self._db.execute(
            f"SELECT {_COLUMNS} FROM approvals WHERE id = ?",  # noqa: S608
            (approval_id,),
        ).fetchone()
        if row is None:
            raise ApprovalError("unknown approval")
        return _record(row)

    def _expire_if_due(self, record: ApprovalRecord) -> ApprovalRecord:
        if record.state in TERMINAL or self._clock() < record.expires_at:
            return record
        self._set_state(record.id, record.state, ApprovalState.EXPIRED)
        return self._load(record.id)

    def _set_state(
        self,
        approval_id: str,
        expected: ApprovalState,
        new: ApprovalState,
        approver: str | None = None,
    ) -> bool:
        with self._db.transaction():
            cursor = self._db.execute(
                "UPDATE approvals SET state = ?, approver = COALESCE(?, approver) "
                "WHERE id = ? AND state = ?",
                (new.value, approver, approval_id, expected.value),
            )
        return bool(cursor.rowcount == 1)

    def _transition(
        self,
        record: ApprovalRecord,
        expected: ApprovalState,
        new: ApprovalState,
        approver: str | None = None,
    ) -> None:
        if record.state is not expected or not self._set_state(record.id, expected, new, approver):
            raise ApprovalError(f"cannot move {record.state.value} to {new.value}")
