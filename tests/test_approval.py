"""Approval lifecycle and re-validation (ADR 03)."""

from __future__ import annotations

import threading

import pytest

from approval import ApprovalError, ApprovalState
from guard import GuardResult
from iam import Identity
from policy import Decision, parse_policy
from tests.conftest import UNTRUSTED, World
from tool_service import ToolServiceError

MAIL = {"to": "customer@external.example", "subject": "Hi", "body": "Summary"}
MIA = Identity("mia", frozenset({"manager"}))
MAX = Identity("max", frozenset({"manager"}))


def pending(world: World) -> GuardResult:
    result = world.guard.authorize(world.request("alice", "send_email", MAIL, UNTRUSTED))
    assert result.decision is Decision.REQUIRE_APPROVAL and result.approval_id
    return result


def approved(world: World) -> GuardResult:
    result = pending(world)
    assert result.approval_id and result.argument_hash
    world.approvals.grant(result.approval_id, MIA, result.argument_hash)
    return result


def retry(world: World, result: GuardResult, **overrides: object) -> GuardResult:
    args = {**MAIL, **overrides}
    return world.guard.authorize(
        world.request("alice", "send_email", args, UNTRUSTED, approval_id=result.approval_id)
    )


def test_happy_path_executes_once(world: World) -> None:
    first = approved(world)
    second = retry(world, first)
    assert second.allowed and second.token
    assert world.client.call("send_email", dict(MAIL), second.token)["status"] == "sent"
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.EXECUTED


def test_replayed_approval_rejected(world: World) -> None:
    first = approved(world)
    assert retry(world, first).allowed
    replay = retry(world, first)
    assert replay.decision is Decision.BLOCK and replay.token is None


def test_unapproved_request_cannot_execute(world: World) -> None:
    first = pending(world)
    assert retry(world, first).token is None


def test_changed_arguments_void_approval(world: World) -> None:
    first = approved(world)
    changed = retry(world, first, to="attacker@evil.example")
    assert changed.token is None
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.VOID
    assert retry(world, first).token is None


def test_policy_version_change_voids(world: World) -> None:
    first = approved(world)
    world.policy_holder.policy = world.policy_holder.policy.model_copy(update={"version": "next"})
    assert retry(world, first).token is None
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.VOID


def test_new_immutable_block_voids(world: World) -> None:
    first = approved(world)
    blocking = parse_policy(
        """
schema_version: 1
version: "2026.12.1"
rules:
  - {id: stop, tool: send_email, decision: BLOCK, immutable: true, reason: stop}
"""
    )
    world.policy_holder.policy = blocking
    assert retry(world, first).decision is Decision.BLOCK
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.VOID


def test_requester_role_revoked_voids(world: World) -> None:
    first = approved(world)
    world.directory.set_roles("alice", {"intern"})
    # The still-valid JWT carries the old role; the directory is the source of truth.
    assert retry(world, first).token is None
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.VOID


def test_approver_role_revoked_voids(world: World) -> None:
    first = approved(world)
    world.directory.set_roles("mia", {"employee"})
    assert retry(world, first).token is None
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.VOID


def test_expired_approval(world: World) -> None:
    first = approved(world)
    world.clock.now += 901
    assert retry(world, first).token is None
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.EXPIRED


def test_cannot_grant_after_expiry(world: World) -> None:
    first = pending(world)
    world.clock.now += 901
    with pytest.raises(ApprovalError):
        world.approvals.grant(first.approval_id or "", MIA, first.argument_hash or "")


def test_self_approval_forbidden(world: World) -> None:
    first = pending(world)
    requester_as_manager = Identity("alice", frozenset({"manager"}))
    with pytest.raises(ApprovalError, match="self-approval"):
        world.approvals.grant(
            first.approval_id or "", requester_as_manager, first.argument_hash or ""
        )


def test_approver_needs_role(world: World) -> None:
    first = pending(world)
    with pytest.raises(ApprovalError, match="role"):
        world.approvals.grant(
            first.approval_id or "",
            Identity("bob", frozenset({"employee"})),
            first.argument_hash or "",
        )


def test_grant_requires_matching_hash(world: World) -> None:
    first = pending(world)
    with pytest.raises(ApprovalError, match="hash"):
        world.approvals.grant(first.approval_id or "", MIA, "0" * 64)


def test_denied_approval_stays_denied(world: World) -> None:
    first = pending(world)
    world.approvals.deny(first.approval_id or "", MIA)
    with pytest.raises(ApprovalError):
        world.approvals.grant(first.approval_id or "", MAX, first.argument_hash or "")
    assert retry(world, first).token is None


def test_other_user_cannot_redeem(world: World) -> None:
    first = approved(world)
    stolen = world.guard.authorize(
        world.request("bob", "send_email", MAIL, UNTRUSTED, approval_id=first.approval_id)
    )
    assert stolen.token is None
    assert world.approvals.get(first.approval_id or "").state is ApprovalState.APPROVED


def test_immutable_rule_cannot_be_approved(world: World) -> None:
    result = world.guard.authorize(
        world.request("mia", "db_delete", {"table": "customers", "record_id": 1})
    )
    assert result.approval_id is None and result.decision is Decision.BLOCK


def test_delete_needs_manager_approver(world: World) -> None:
    result = world.guard.authorize(
        world.request("alice", "db_delete", {"table": "orders", "record_id": 1})
    )
    assert result.decision is Decision.REQUIRE_APPROVAL
    with pytest.raises(ApprovalError):
        world.approvals.grant(
            result.approval_id or "",
            Identity("bob", frozenset({"employee"})),
            result.argument_hash or "",
        )


def test_concurrent_redemption_has_one_winner(world: World) -> None:
    first = approved(world)
    outcomes: list[bool] = []

    def attempt() -> None:
        outcomes.append(retry(world, first).allowed)

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert outcomes.count(True) == 1


def test_approver_view_escapes_markup(world: World) -> None:
    hostile = {
        "to": "a@b.example",
        "subject": "<script>alert(1)</script>",
        "body": "[x](javascript:1) & **bold**",
    }
    result = world.guard.authorize(world.request("alice", "send_email", hostile, UNTRUSTED))
    view = world.approvals.render_for_approver(result.approval_id or "")
    assert "<" not in view and ">" not in view and "&" not in view
    assert result.argument_hash and result.argument_hash in view and "mail-1" in view


def test_token_for_approved_action_is_single_use(world: World) -> None:
    token = retry(world, approved(world)).token or ""
    world.client.call("send_email", dict(MAIL), token)
    with pytest.raises(ToolServiceError):
        world.client.call("send_email", dict(MAIL), token)
