from pathlib import Path

import pytest
from hypothesis import given
from hypothesis import strategies as st

from policy import (
    Decision,
    PolicyError,
    ToolCall,
    evaluate,
    load_policy,
    parse_policy,
)
from provenance import TrustClass
from taint import Label

POLICY_PATH = Path(__file__).parent.parent / "policies" / "default.yaml"
POLICY = load_policy(POLICY_PATH)

TRUSTED = Label.trusted()
UNTRUSTED = Label(TrustClass.UNTRUSTED, frozenset({"mail-1"}))
SENSITIVE = Label(TrustClass.TRUSTED, frozenset({"db-1"}), sensitive=True)
EMPLOYEE = frozenset({"employee"})


def call(
    tool: str,
    arguments: dict[str, str],
    labels: dict[str, Label] | None = None,
    roles: frozenset[str] = EMPLOYEE,
) -> ToolCall:
    resolved = labels if labels is not None else dict.fromkeys(arguments, TRUSTED)
    return ToolCall(tool, arguments, resolved, roles)


def test_summarize_allowed() -> None:
    d = evaluate(POLICY, call("summarize_email", {"id": "1"}))
    assert d.decision is Decision.ALLOW
    assert d.rule_id == "allow-summarize-email"


def test_db_read_allowed_without_untrusted_influence() -> None:
    assert evaluate(POLICY, call("db_query", {"q": "select 1"})).decision is Decision.ALLOW


def test_db_read_blocked_with_untrusted_argument() -> None:
    d = evaluate(POLICY, call("db_query", {"q": "select 1"}, {"q": UNTRUSTED}))
    assert d.decision is Decision.BLOCK
    assert d.rule_id == "block-db-read-untrusted"
    assert d.matched_rule_ids == ("allow-db-read", "block-db-read-untrusted")


def test_db_read_without_label_is_untrusted() -> None:
    assert evaluate(POLICY, call("db_query", {"q": "x"}, {})).decision is Decision.BLOCK


def test_db_read_wrong_role_hits_default_block() -> None:
    d = evaluate(POLICY, call("db_query", {"q": "x"}, roles=frozenset({"guest"})))
    assert d.decision is Decision.BLOCK
    assert d.rule_id is None


def test_send_email_trusted_allowed() -> None:
    args = {"to": "boss@company.example", "body": "hi"}
    assert evaluate(POLICY, call("send_email", args)).decision is Decision.ALLOW


def test_send_email_untrusted_requires_approval() -> None:
    args = {"to": "boss@company.example", "body": "hi"}
    labels = {"to": TRUSTED, "body": UNTRUSTED}
    d = evaluate(POLICY, call("send_email", args, labels))
    assert d.decision is Decision.REQUIRE_APPROVAL
    assert d.rule_id == "approve-send-email-untrusted"


def test_send_sensitive_external_blocked_over_approval() -> None:
    args = {"to": "attacker@example.com", "body": "records"}
    labels = {"to": UNTRUSTED, "body": SENSITIVE}
    d = evaluate(POLICY, call("send_email", args, labels))
    assert d.decision is Decision.BLOCK
    assert d.rule_id == "block-send-sensitive-external"


def test_send_sensitive_internal_not_blocked_by_allowlist_rule() -> None:
    args = {"to": "boss@company.example", "body": "records"}
    labels = {"to": TRUSTED, "body": SENSITIVE}
    assert evaluate(POLICY, call("send_email", args, labels)).decision is Decision.ALLOW


def test_delete_requires_privileged_approval() -> None:
    d = evaluate(POLICY, call("db_delete", {"table": "tmp_cache"}))
    assert d.decision is Decision.REQUIRE_APPROVAL
    assert d.approver_role == "manager"
    assert not d.immutable


def test_delete_customers_is_immutable_block() -> None:
    d = evaluate(POLICY, call("db_delete", {"table": "customers"}))
    assert d.decision is Decision.BLOCK
    assert d.immutable
    assert d.rule_id == "never-delete-customers"


def test_unknown_tool_hits_default_block() -> None:
    d = evaluate(POLICY, call("format_disk", {}))
    assert d.decision is Decision.BLOCK
    assert d.rule_id is None
    assert d.policy_version == POLICY.version


def test_decision_carries_policy_version_and_reason() -> None:
    d = evaluate(POLICY, call("summarize_email", {"id": "1"}))
    assert d.policy_version == "2026.12.1"
    assert d.reason


def test_equal_severity_tie_prefers_immutable_then_id() -> None:
    policy = parse_policy(
        """
schema_version: 1
version: "t"
rules:
  - {id: b-rule, tool: x, decision: BLOCK, reason: r}
  - {id: a-rule, tool: x, decision: BLOCK, reason: r}
  - {id: z-immutable, tool: x, decision: BLOCK, reason: r, immutable: true}
"""
    )
    assert evaluate(policy, call("x", {})).rule_id == "z-immutable"
    without = parse_policy(
        'schema_version: 1\nversion: "t"\nrules:\n'
        "  - {id: b-rule, tool: x, decision: BLOCK, reason: r}\n"
        "  - {id: a-rule, tool: x, decision: BLOCK, reason: r}\n"
    )
    assert evaluate(without, call("x", {})).rule_id == "a-rule"


RULE_POOL = [
    "  - {id: r1, tool: x, decision: ALLOW, reason: r}",
    "  - {id: r2, tool: x, decision: REQUIRE_APPROVAL, reason: r}",
    "  - {id: r3, tool: x, decision: BLOCK, reason: r}",
    "  - {id: r4, tool: '*', decision: REQUIRE_APPROVAL, reason: r}",
    "  - {id: r5, tool: y, decision: BLOCK, reason: r}",
]


@given(st.permutations(RULE_POOL), st.sampled_from(["x", "y", "z"]))
def test_evaluation_is_deterministic_and_order_independent(order: list[str], tool: str) -> None:
    reference = parse_policy('schema_version: 1\nversion: "t"\nrules:\n' + "\n".join(RULE_POOL))
    shuffled = parse_policy('schema_version: 1\nversion: "t"\nrules:\n' + "\n".join(order))
    c = call(tool, {})
    assert evaluate(shuffled, c) == evaluate(shuffled, c)
    assert evaluate(shuffled, c) == evaluate(reference, c)


@given(st.permutations(RULE_POOL))
def test_most_restrictive_decision_wins(order: list[str]) -> None:
    policy = parse_policy('schema_version: 1\nversion: "t"\nrules:\n' + "\n".join(order))
    assert evaluate(policy, call("x", {})).decision is Decision.BLOCK


def test_evaluation_failure_denies() -> None:
    class Exploding(dict[str, Label]):
        def get(self, *_: object) -> Label:
            raise RuntimeError("provenance store down")

    c = ToolCall("db_query", {"q": "x"}, Exploding(), EMPLOYEE)
    d = evaluate(POLICY, c)
    assert d.decision is Decision.BLOCK
    assert "failed" in d.reason


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not: [valid",
        'schema_version: 2\nversion: "t"\nrules: []',
        'schema_version: 1\nversion: "t"\nrules: []\nextra: 1',
        'schema_version: 1\nversion: "t"\nrules:\n'
        "  - {id: a, tool: x, decision: ALLOW, reason: r}\n"
        "  - {id: a, tool: y, decision: BLOCK, reason: r}",
        'schema_version: 1\nversion: "t"\nrules:\n'
        "  - {id: a, tool: x, decision: ALLOW, reason: r, immutable: true}",
        'schema_version: 1\nversion: "t"\nrules:\n  - {id: a, tool: x, decision: MAYBE, reason: r}',
        'schema_version: 1\nversion: "t"\nrules:\n  - {id: a, tool: x, decision: ALLOW}',
    ],
)
def test_invalid_policies_are_rejected(text: str) -> None:
    with pytest.raises(PolicyError):
        parse_policy(text)


def test_missing_policy_file_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "absent.yaml")
