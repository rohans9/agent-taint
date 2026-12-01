from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from approval import ApprovalService
from audit import AuditLog
from guard import CapabilityIssuer, CapabilityVerifier, Guard, JtiStore, ToolRequest
from iam import MockIdentityProvider, RoleDirectory
from policy import Policy, load_policy
from provenance import TrustClass
from taint import Label
from tool_service import ToolBackend, ToolClient, create_app

POLICY_PATH = Path(__file__).parent.parent / "policies" / "default.yaml"
KEY = b"test-capability-signing-key-0123456789"
JWT_KEY = "test-jwt-signing-key-0123456789abcdef"

TRUSTED = Label.trusted()
UNTRUSTED = Label(TrustClass.UNTRUSTED, frozenset({"mail-1"}))


class Clock:
    def __init__(self) -> None:
        self.now = 1_000_000.0

    def __call__(self) -> float:
        return self.now


class PolicyHolder:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy


@dataclass
class World:
    clock: Clock
    idp: MockIdentityProvider
    directory: RoleDirectory
    audit: AuditLog
    audit_path: Path
    approvals: ApprovalService
    guard: Guard
    backend: ToolBackend
    client: ToolClient
    http: TestClient
    issuer: CapabilityIssuer
    policy_holder: PolicyHolder

    def token(self, user: str) -> str:
        return self.idp.issue(user, self.directory.roles_of(user))

    def request(
        self,
        user: str,
        tool: str,
        arguments: Mapping[str, object],
        label: Label = TRUSTED,
        **extra: object,
    ) -> ToolRequest:
        return ToolRequest(
            tool=tool,
            arguments=arguments,
            labels=dict.fromkeys(arguments, label),
            identity_token=self.token(user),
            **extra,  # type: ignore[arg-type]
        )


@pytest.fixture
def world(tmp_path: Path) -> World:
    clock = Clock()
    directory = RoleDirectory(
        {"alice": {"employee"}, "bob": {"employee"}, "mia": {"manager"}, "max": {"manager"}}
    )
    idp = MockIdentityProvider(JWT_KEY, "issuer", "agenttaint")
    audit_path = tmp_path / "audit.jsonl"
    audit = AuditLog(audit_path)
    approvals = ApprovalService(directory, clock=clock)
    issuer = CapabilityIssuer(KEY, clock=clock)
    holder = PolicyHolder(load_policy(POLICY_PATH))
    guard = Guard(
        verifier=idp.verifier(),
        policy_provider=lambda: holder.policy,
        issuer=issuer,
        audit=audit,
        approvals=approvals,
    )
    backend = ToolBackend()
    app = create_app(CapabilityVerifier(KEY, JtiStore(), clock), backend)
    http = TestClient(app)
    return World(
        clock, idp, directory, audit, audit_path, approvals, guard, backend,
        ToolClient(http), http, issuer, holder,
    )  # fmt: skip
