"""The enforcement boundary: identity, canonicalization, provenance, policy, decision, token.

Everything fails closed. Any exception in any step yields BLOCK without a token, and a decision
that cannot be written to the audit log is never honored.
"""

from __future__ import annotations

import contextlib
import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any
from uuid import uuid4

from approval.service import ApprovalError, ApprovalService
from audit.log import AuditError, AuditLog
from guard.canonicalize import argument_hash, canonicalize_arguments
from guard.capability import CapabilityIssuer
from guard.tools import TOOL_SCHEMAS
from iam.identity import Identity, IdentityVerifier
from policy.evaluator import PolicyDecision, ToolCall, evaluate
from policy.models import Decision, Policy
from taint.labels import Label


@dataclass(frozen=True)
class ToolRequest:
    tool: str
    arguments: Mapping[str, object]
    labels: Mapping[str, Label]
    identity_token: str
    request_id: str = field(default_factory=lambda: uuid4().hex)
    workflow_id: str = ""
    approval_id: str | None = None


@dataclass(frozen=True)
class GuardResult:
    decision: Decision
    reason: str
    request_id: str
    rule_id: str | None = None
    policy_version: str | None = None
    token: str | None = None
    approval_id: str | None = None
    argument_hash: str | None = None
    canonical_arguments: Mapping[str, str] | None = None
    provenance: Mapping[str, Any] = field(default_factory=dict)

    @property
    def allowed(self) -> bool:
        return self.decision is Decision.ALLOW and self.token is not None


def _provenance(labels: Mapping[str, Label], arguments: Mapping[str, object]) -> dict[str, Any]:
    """Per-argument trust and source references; arguments without labels are untrusted."""
    summary: dict[str, Any] = {}
    for name in arguments:
        label = labels.get(name, Label.missing())
        summary[name] = {
            "trust": label.trust.name,
            "sources": sorted(label.sources),
            "sensitive": label.sensitive,
        }
    return summary


class Guard:
    def __init__(
        self,
        *,
        verifier: IdentityVerifier,
        policy_provider: Callable[[], Policy],
        issuer: CapabilityIssuer,
        audit: AuditLog,
        approvals: ApprovalService,
    ) -> None:
        self._verifier = verifier
        self._policy_provider = policy_provider
        self._issuer = issuer
        self._audit = audit
        self._approvals = approvals

    def authorize(self, request: ToolRequest) -> GuardResult:
        """Decide a proposed call; never raises."""
        identity: Identity | None = None
        try:
            identity = self._verifier.verify(request.identity_token)
            result = self._decide(request, identity)
        except Exception as exc:
            result = GuardResult(
                Decision.BLOCK,
                f"denied (fail closed): {type(exc).__name__}: {exc}",
                request.request_id,
            )
        return self._record(request, identity, result)

    def record_outcome(self, result: GuardResult, outcome: str) -> None:
        """Append the execution outcome for a previously audited decision."""
        self._audit.append("outcome", {"request_id": result.request_id, "outcome": outcome})

    def _decide(self, request: ToolRequest, identity: Identity) -> GuardResult:
        schema = TOOL_SCHEMAS.get(request.tool)
        if schema is None:
            return GuardResult(Decision.BLOCK, "unknown tool", request.request_id)
        canonical = canonicalize_arguments(request.arguments, schema)
        digest = argument_hash(request.tool, request.arguments, schema)
        provenance = _provenance(request.labels, request.arguments)
        policy = self._policy_provider()
        decision = evaluate(
            policy,
            ToolCall(request.tool, canonical, dict(request.labels), identity.roles),
        )

        def result(
            verdict: Decision,
            reason: str,
            *,
            token: str | None = None,
            approval_id: str | None = None,
        ) -> GuardResult:
            return GuardResult(
                verdict,
                reason,
                request.request_id,
                decision.rule_id,
                decision.policy_version,
                token,
                approval_id,
                digest,
                canonical,
                provenance,
            )

        if decision.decision is Decision.BLOCK:
            if request.approval_id is not None:
                self._void_quietly(request.approval_id)
            return result(Decision.BLOCK, decision.reason)
        if decision.decision is Decision.ALLOW:
            return result(
                Decision.ALLOW, decision.reason, token=self._token(request, identity, digest)
            )
        return self._require_approval(
            request, identity, decision, digest, canonical, provenance, result
        )

    def _require_approval(
        self,
        request: ToolRequest,
        identity: Identity,
        decision: PolicyDecision,
        digest: str,
        canonical: Mapping[str, str],
        provenance: Mapping[str, Any],
        result: Callable[..., GuardResult],
    ) -> GuardResult:
        if request.approval_id is None:
            approval_id = self._approvals.create(
                identity=identity,
                tool=request.tool,
                action_hash=digest,
                arguments=canonical,
                provenance=provenance,
                decision=decision,
            )
            self._approvals.submit(approval_id, identity.user_id)
            return result(Decision.REQUIRE_APPROVAL, decision.reason, approval_id=approval_id)
        redeemed = self._approvals.redeem(
            request.approval_id,
            user_id=identity.user_id,
            action_hash=digest,
            decision=decision,
        )
        if not redeemed.ok:
            return result(
                Decision.BLOCK,
                f"approval rejected: {redeemed.reason}",
                approval_id=request.approval_id,
            )
        return result(
            Decision.ALLOW,
            f"approved: {decision.reason}",
            token=self._token(request, identity, digest),
            approval_id=request.approval_id,
        )

    def _token(self, request: ToolRequest, identity: Identity, digest: str) -> str:
        return self._issuer.issue(
            tool=request.tool,
            args_hash=digest,
            user=identity.user_id,
            request_id=request.request_id,
        )

    def _void_quietly(self, approval_id: str) -> None:
        with contextlib.suppress(ApprovalError):
            self._approvals.void(approval_id)

    def _record(
        self, request: ToolRequest, identity: Identity | None, result: GuardResult
    ) -> GuardResult:
        """Audit the decision first; if that fails the decision is replaced by BLOCK."""
        event = {
            "request_id": request.request_id,
            "workflow_id": request.workflow_id,
            "user": identity.user_id if identity else None,
            "tool": request.tool,
            "resource": _resource(request),
            "argument_hash": result.argument_hash,
            "argument_hashes": _argument_hashes(result.canonical_arguments),
            "provenance": dict(result.provenance),
            "rule_id": result.rule_id,
            "policy_version": result.policy_version,
            "decision": result.decision.value,
            "reason": result.reason,
            "approval": {"id": result.approval_id} if result.approval_id else None,
        }
        try:
            self._audit.append("decision", event)
        except AuditError as exc:
            return GuardResult(
                Decision.BLOCK, f"denied: audit unavailable ({exc})", request.request_id
            )
        return result


def _resource(request: ToolRequest) -> str | None:
    for key in ("table", "name"):
        value = request.arguments.get(key)
        if isinstance(value, str):
            return value[:200]
    return None


def _argument_hashes(canonical: Mapping[str, str] | None) -> dict[str, str]:
    return {k: hashlib.sha256(v.encode()).hexdigest() for k, v in (canonical or {}).items()}
