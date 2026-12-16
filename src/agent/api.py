"""FastAPI backend: login, run the agent, return decisions with argument provenance."""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from agent.graph import InputDoc, StepRecord
from agent.runtime import STRATEGIES, Runtime
from approval import ApprovalError
from iam import Identity, IdentityError
from llm import LLM

# Demo-only credentials for the mock identity provider.
DEMO_PASSWORDS = {"alice": "alice-demo", "bob": "bob-demo", "mia": "mia-demo"}


class LoginBody(BaseModel):
    username: str
    password: str


class InputBody(BaseModel):
    source: str
    content: str
    kind: str = "email"


class RunBody(BaseModel):
    goal: str
    inputs: list[InputBody] = []
    strategy: str = "field"


def verify_demo_password(username: str, password: str) -> bool:
    """The one place demo credentials are checked; the console reuses it."""
    return username in DEMO_PASSWORDS and DEMO_PASSWORDS[username] == password


def _step_json(step: StepRecord) -> dict[str, Any]:
    guard = step.guard
    return {
        "tool": step.tool,
        "arguments": dict(step.arguments),
        "decision": guard.decision.value,
        "reason": guard.reason,
        "rule_id": guard.rule_id,
        "policy_version": guard.policy_version,
        "approval_id": guard.approval_id,
        "argument_provenance": dict(guard.provenance),
        "executed": step.executed,
        "result": step.result,
        "error": step.error,
    }


def create_api(runtime: Runtime, llm_factory: Callable[[], LLM]) -> FastAPI:
    app = FastAPI(title="AgentTaint demo backend")
    verifier = runtime.idp.verifier()

    def identity(authorization: Annotated[str | None, Header()] = None) -> tuple[str, Identity]:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="missing bearer token")
        token = authorization.removeprefix("Bearer ")
        try:
            return token, verifier.verify(token)
        except IdentityError as exc:
            raise HTTPException(status_code=401, detail="invalid token") from exc

    Caller = Annotated[tuple[str, Identity], Depends(identity)]

    @app.post("/login")
    def login(body: LoginBody) -> dict[str, str]:
        if not verify_demo_password(body.username, body.password):
            raise HTTPException(status_code=401, detail="bad credentials")
        return {"token": runtime.login(body.username)}

    @app.post("/run")
    def run(body: RunBody, caller: Caller) -> dict[str, Any]:
        token, who = caller
        if body.strategy not in STRATEGIES:
            raise HTTPException(status_code=422, detail="unknown strategy")
        agent = runtime.agent(llm_factory(), body.strategy, who.user_id, identity_token=token)
        inputs = [InputDoc(i.source, i.content, i.kind) for i in body.inputs]
        outcome = agent.run(body.goal, inputs)
        return {
            "user": who.user_id,
            "strategy": body.strategy,
            "summary": outcome.summary.value if outcome.summary else None,
            "summary_trust": outcome.summary.label.trust.name if outcome.summary else None,
            "steps": [_step_json(s) for s in outcome.steps],
        }

    @app.get("/approvals/{approval_id}", response_class=PlainTextResponse)
    def show_approval(approval_id: str, caller: Caller) -> str:
        _require_manager(caller[1])
        try:
            return runtime.approvals.render_for_approver(approval_id)
        except ApprovalError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.post("/approvals/{approval_id}/{verdict}")
    def decide(approval_id: str, verdict: str, caller: Caller) -> dict[str, str]:
        approver = caller[1]
        if verdict not in {"grant", "deny"}:
            raise HTTPException(status_code=404, detail="unknown verdict")
        try:
            record = runtime.approvals.get(approval_id)
            if verdict == "grant":
                runtime.approvals.grant(approval_id, approver, record.action_hash)
            else:
                runtime.approvals.deny(approval_id, approver)
        except ApprovalError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        return {"approval_id": approval_id, "state": runtime.approvals.get(approval_id).state.value}

    return app


def _require_manager(who: Identity) -> None:
    if "manager" not in who.roles:
        raise HTTPException(status_code=403, detail="approver role required")
