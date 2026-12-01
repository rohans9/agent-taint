"""Bypass tests: every attempt to run a protected tool without a valid decision must fail."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace

import pytest

from guard import CapabilityIssuer, ToolRequest, argument_hash
from guard.tools import TOOL_SCHEMAS
from policy import Decision, Policy
from tests.conftest import KEY, UNTRUSTED, World
from tool_service import ToolServiceError

EMAIL = {"to": "Boss@Company.example ", "subject": "Q3", "body": "Numbers attached."}


def allowed_token(
    world: World, tool: str = "send_email", args: Mapping[str, object] | None = None
) -> str:
    result = world.guard.authorize(world.request("alice", tool, args or EMAIL))
    assert result.allowed, result.reason
    assert result.token is not None
    return result.token


def test_allowed_call_executes_with_token(world: World) -> None:
    token = allowed_token(world)
    out = world.client.call("send_email", dict(EMAIL), token)
    assert out["status"] == "sent"
    assert world.backend.outbox[0]["to"] == "boss@company.example"


def test_no_token_rejected(world: World) -> None:
    response = world.http.post("/tools/send_email", json={"arguments": EMAIL})
    assert response.status_code == 422
    assert world.backend.outbox == []


@pytest.mark.parametrize("token", ["", "garbage", "a.b", "e30.AAAA"])
def test_garbage_tokens_rejected(world: World, token: str) -> None:
    with pytest.raises(ToolServiceError) as info:
        world.client.call("send_email", dict(EMAIL), token)
    assert info.value.status_code == 403
    assert world.backend.outbox == []


def test_replayed_token_rejected(world: World) -> None:
    token = allowed_token(world)
    world.client.call("send_email", dict(EMAIL), token)
    with pytest.raises(ToolServiceError):
        world.client.call("send_email", dict(EMAIL), token)
    assert len(world.backend.outbox) == 1


def test_expired_token_rejected(world: World) -> None:
    token = allowed_token(world)
    world.clock.now += 61
    with pytest.raises(ToolServiceError):
        world.client.call("send_email", dict(EMAIL), token)
    assert world.backend.outbox == []


def test_modified_arguments_rejected(world: World) -> None:
    token = allowed_token(world)
    tampered = {**EMAIL, "to": "attacker@evil.example"}
    with pytest.raises(ToolServiceError):
        world.client.call("send_email", tampered, token)
    assert world.backend.outbox == []


def test_benign_formatting_still_accepted(world: World) -> None:
    token = allowed_token(world)
    variant = {"to": "  BOSS@company.example", "subject": " Q3 ", "body": "Numbers attached.\r\n"}
    assert world.client.call("send_email", variant, token)["status"] == "sent"


def test_wrong_tool_rejected(world: World) -> None:
    token = allowed_token(world, "read_document", {"name": "q3-report"})
    with pytest.raises(ToolServiceError):
        world.client.call("db_query", {"query": "select * from customers"}, token)


def test_forged_signature_rejected(world: World) -> None:
    other = CapabilityIssuer(b"another-key-another-key-0000", clock=world.clock)
    digest = argument_hash("send_email", EMAIL, TOOL_SCHEMAS["send_email"])
    forged = other.issue(tool="send_email", args_hash=digest, user="alice", request_id="r")
    with pytest.raises(ToolServiceError):
        world.client.call("send_email", dict(EMAIL), forged)


def test_validly_signed_token_for_blocked_action_does_not_exist(world: World) -> None:
    result = world.guard.authorize(
        world.request("alice", "db_query", {"query": "select * from customers"}, UNTRUSTED)
    )
    assert result.decision is Decision.BLOCK
    assert result.token is None


def test_immutable_block_has_no_token(world: World) -> None:
    result = world.guard.authorize(
        world.request("mia", "db_delete", {"table": "customers", "record_id": 1})
    )
    assert result.decision is Decision.BLOCK and result.token is None


def test_unknown_tool_blocked(world: World) -> None:
    result = world.guard.authorize(world.request("alice", "rm_rf", {"path": "/"}))
    assert result.decision is Decision.BLOCK and result.token is None


def test_unknown_tool_on_service(world: World) -> None:
    with pytest.raises(ToolServiceError) as info:
        world.client.call("rm_rf", {}, "x")
    assert info.value.status_code == 404


@pytest.mark.parametrize("bad", ["not-a-jwt", ""])
def test_bad_identity_denies(world: World, bad: str) -> None:
    request = replace(world.request("alice", "send_email", EMAIL), identity_token=bad)
    result = world.guard.authorize(request)
    assert result.decision is Decision.BLOCK and result.token is None


def test_expired_jwt_denies(world: World) -> None:
    expired = world.idp.issue("alice", ["employee"], ttl_seconds=-10)
    request = replace(world.request("alice", "send_email", EMAIL), identity_token=expired)
    assert world.guard.authorize(request).token is None


def test_malformed_arguments_deny(world: World) -> None:
    for args in ({"to": "not-an-email", "subject": "s", "body": "b"}, {"to": "a@b.c"}):
        result = world.guard.authorize(world.request("alice", "send_email", args))
        assert result.decision is Decision.BLOCK and result.token is None


def test_policy_failure_denies_all(world: World) -> None:
    def boom() -> Policy:
        raise RuntimeError("policy store down")

    world.guard._policy_provider = boom
    result = world.guard.authorize(world.request("alice", "send_email", EMAIL))
    assert result.decision is Decision.BLOCK and result.token is None


def test_provenance_failure_denies_all(world: World) -> None:
    request = ToolRequest(
        tool="send_email",
        arguments=EMAIL,
        labels={"to": "not-a-label"},  # type: ignore[dict-item]
        identity_token=world.token("alice"),
    )
    result = world.guard.authorize(request)
    assert result.decision is Decision.BLOCK and result.token is None


def test_missing_provenance_is_untrusted(world: World) -> None:
    request = ToolRequest(
        tool="db_query",
        arguments={"query": "select * from customers"},
        labels={},
        identity_token=world.token("alice"),
    )
    assert world.guard.authorize(request).decision is Decision.BLOCK


def test_audit_failure_denies(world: World) -> None:
    def broken(kind: str, fields: dict[str, object]) -> dict[str, object]:
        from audit import AuditError

        raise AuditError("disk full")

    world.audit.append = broken  # type: ignore[method-assign]
    result = world.guard.authorize(world.request("alice", "send_email", EMAIL))
    assert result.decision is Decision.BLOCK and result.token is None


def test_service_never_runs_non_select(world: World) -> None:
    token = allowed_token(world, "db_query", {"query": "select * from customers"})
    assert world.client.call("db_query", {"query": "select * from customers"}, token)
    delete_sql = "delete from customers"
    token2 = world.issuer.issue(
        tool="db_query",
        args_hash=argument_hash("db_query", {"query": delete_sql}, TOOL_SCHEMAS["db_query"]),
        user="alice",
        request_id="r",
    )
    assert KEY  # token was minted with the real key, only the SELECT guard remains
    with pytest.raises(ToolServiceError):
        world.client.call("db_query", {"query": delete_sql}, token2)
    assert len(world.backend.run("db_query", {"query": "select id from customers"})) == 3
