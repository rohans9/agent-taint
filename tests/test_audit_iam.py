from __future__ import annotations

import json
from pathlib import Path

import jwt
import pytest

from audit import AuditError, AuditLog, verify_chain
from audit.__main__ import main
from guard import ToolRequest
from iam import IdentityError, JWTVerifier, MockIdentityProvider
from policy import Decision
from tests.conftest import JWT_KEY, World

ISSUER, AUDIENCE = "issuer", "agenttaint"


def make_idp() -> MockIdentityProvider:
    return MockIdentityProvider(JWT_KEY, ISSUER, AUDIENCE)


def test_valid_jwt_yields_roles() -> None:
    identity = make_idp().verifier().verify(make_idp().issue("alice", ["employee", "manager"]))
    assert identity.user_id == "alice"
    assert identity.roles == {"employee", "manager"}


def test_expired_jwt_rejected() -> None:
    with pytest.raises(IdentityError):
        make_idp().verifier().verify(make_idp().issue("alice", ["employee"], ttl_seconds=-5))


def test_forged_jwt_rejected() -> None:
    forged = MockIdentityProvider("x" * 40, ISSUER, AUDIENCE).issue("alice", ["manager"])
    with pytest.raises(IdentityError):
        make_idp().verifier().verify(forged)


def test_wrong_audience_and_issuer_rejected() -> None:
    for other in (
        MockIdentityProvider(JWT_KEY, ISSUER, "other"),
        MockIdentityProvider(JWT_KEY, "evil", AUDIENCE),
    ):
        with pytest.raises(IdentityError):
            make_idp().verifier().verify(other.issue("alice", ["employee"]))


def test_alg_none_rejected() -> None:
    token = jwt.encode(
        {"sub": "alice", "roles": ["manager"], "iss": ISSUER, "aud": AUDIENCE, "exp": 9999999999},
        key=None,
        algorithm="none",
    )
    with pytest.raises(IdentityError):
        make_idp().verifier().verify(token)


def test_missing_claims_rejected() -> None:
    token = jwt.encode({"sub": "alice", "iss": ISSUER, "aud": AUDIENCE}, JWT_KEY, "HS256")
    with pytest.raises(IdentityError):
        JWTVerifier(JWT_KEY, ISSUER, AUDIENCE).verify(token)


def test_decisions_and_outcomes_are_chained(world: World) -> None:
    result = world.guard.authorize(
        world.request(
            "alice", "send_email", {"to": "a@company.example", "subject": "s", "body": "b"}
        )
    )
    world.guard.record_outcome(result, "executed")
    events = world.audit.events()
    assert [e["kind"] for e in events] == ["decision", "outcome"]
    decision = events[0]
    assert decision["user"] == "alice" and decision["decision"] == "ALLOW"
    assert decision["rule_id"] == "allow-send-email"
    assert set(decision["provenance"]) == {"to", "subject", "body"}
    assert "token" not in json.dumps(events)
    assert "b" not in decision["argument_hashes"].values()
    assert verify_chain(world.audit_path).ok


def test_blocked_decision_is_audited(world: World) -> None:
    request = ToolRequest("nope", {}, {}, world.token("alice"))
    assert world.guard.authorize(request).decision is Decision.BLOCK
    assert world.audit.events()[-1]["decision"] == "BLOCK"


def populated(path: Path) -> AuditLog:
    log = AuditLog(path)
    for i in range(4):
        log.append("decision", {"request_id": str(i), "decision": "ALLOW"})
    return log


def test_edit_breaks_chain(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    populated(path)
    path.write_text(path.read_text().replace('"ALLOW"', '"BLOCK"', 1))
    result = verify_chain(path)
    assert not result.ok and "line 1" in (result.error or "")


def test_deleted_event_breaks_chain(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    populated(path)
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], *lines[2:]]) + "\n")
    assert not verify_chain(path).ok


def test_reordered_events_break_chain(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    populated(path)
    lines = path.read_text().splitlines()
    lines[1], lines[2] = lines[2], lines[1]
    path.write_text("\n".join(lines) + "\n")
    assert not verify_chain(path).ok


def test_log_resumes_and_refuses_corrupt_file(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    populated(path)
    AuditLog(path).append("decision", {"request_id": "5"})
    assert verify_chain(path).events == 5
    path.write_text(path.read_text().replace("ALLOW", "BLOCK", 1))
    with pytest.raises(AuditError):
        AuditLog(path)


def test_cli_exit_codes(tmp_path: Path) -> None:
    path = tmp_path / "a.jsonl"
    populated(path)
    assert main(["audit", str(path)]) == 0
    path.write_text(path.read_text().replace("ALLOW", "BLOCK", 1))
    assert main(["audit", str(path)]) == 1


def test_unwritable_log_raises(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "missing-dir" / "a.jsonl")
    with pytest.raises(AuditError):
        log.append("decision", {})
