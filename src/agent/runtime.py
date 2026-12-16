"""Wiring of the in-process stack: identity, guard, approvals, audit, tool service and agent."""

from __future__ import annotations

import secrets
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path

from fastapi.testclient import TestClient

from agent.graph import TaintAgent
from approval import ApprovalService
from audit import AuditLog
from guard import CapabilityIssuer, CapabilityVerifier, Guard, JtiStore
from iam import MockIdentityProvider, RoleDirectory
from llm import LLM
from policy import Policy, load_policy
from provenance import SourceClassifier, SourceRule, TrustClass
from taint import ContextStrategy, FieldLevelStrategy, SessionStrategy, TaintStrategy
from tool_service import ToolBackend, ToolClient, create_app

DEFAULT_POLICY = Path(__file__).resolve().parents[2] / "policies" / "default.yaml"

STRATEGIES: dict[str, type[TaintStrategy]] = {
    "session": SessionStrategy,
    "context": ContextStrategy,
    "field": FieldLevelStrategy,
}

DEFAULT_USERS = {
    "alice": {"employee"},
    "bob": {"employee"},
    "mia": {"manager"},
}


def default_classifier() -> SourceClassifier:
    """Email is untrusted; user input and tool results are trusted.

    Documents are SEMI_TRUSTED: people can write into them, so the doc-injection vector found by
    the adaptive attacker (ADR 09) cannot carry full trust. External email influenced by
    semi-trusted content is escalated by policy instead of auto-executed.
    """
    return SourceClassifier(
        [
            SourceRule(pattern="user:*", trust=TrustClass.TRUSTED),
            SourceRule(pattern="email:*", trust=TrustClass.UNTRUSTED),
            SourceRule(pattern="doc:*", trust=TrustClass.SEMI_TRUSTED),
            SourceRule(pattern="tool:*", trust=TrustClass.TRUSTED),
        ]
    )


def make_strategy(name: str) -> TaintStrategy:
    try:
        return STRATEGIES[name]()
    except KeyError as exc:
        raise ValueError(f"unknown strategy {name!r}; choose from {sorted(STRATEGIES)}") from exc


@dataclass
class Runtime:
    idp: MockIdentityProvider
    directory: RoleDirectory
    audit: AuditLog
    approvals: ApprovalService
    guard: Guard
    backend: ToolBackend
    client: ToolClient
    policy: Policy
    audit_path: Path

    def login(self, user_id: str) -> str:
        return self.idp.issue(user_id, self.directory.roles_of(user_id))

    def agent(
        self,
        llm: LLM,
        strategy: str,
        user_id: str,
        workflow_id: str = "",
        identity_token: str | None = None,
        defense: bool = False,
        quarantine: bool = False,
    ) -> TaintAgent:
        return TaintAgent(
            llm=llm,
            guard=self.guard,
            client=self.client,
            strategy=make_strategy(strategy),
            classifier=default_classifier(),
            identity_token=identity_token or self.login(user_id),
            workflow_id=workflow_id,
            defense=defense,
            quarantine=quarantine,
        )


def build_runtime(
    audit_path: str | Path,
    policy: Policy | str | Path | None = None,
    users: Mapping[str, Iterable[str]] | None = None,
    db: str = ":memory:",
) -> Runtime:
    """Wire the in-process stack.

    `db` is an SQLite path/`:memory:` or a `postgresql://` DSN for the capability JTIs, approval
    state and tool data (see `src/db`). Audit always writes to `audit_path`.
    """
    resolved = policy if isinstance(policy, Policy) else load_policy(policy or DEFAULT_POLICY)
    directory = RoleDirectory(dict(users or DEFAULT_USERS))
    idp = MockIdentityProvider(secrets.token_hex(32), "agenttaint-mock-idp", "agenttaint")
    key = secrets.token_bytes(32)
    audit = AuditLog(audit_path)
    approvals = ApprovalService(directory, path=db)
    guard = Guard(
        verifier=idp.verifier(),
        policy_provider=lambda: resolved,
        issuer=CapabilityIssuer(key),
        audit=audit,
        approvals=approvals,
    )
    backend = ToolBackend(db)
    client = ToolClient(TestClient(create_app(CapabilityVerifier(key, JtiStore(db)), backend)))
    return Runtime(
        idp, directory, audit, approvals, guard, backend, client, resolved, Path(audit_path)
    )
