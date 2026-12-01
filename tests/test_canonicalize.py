import itertools

import pytest

from guard import ArgKind, CanonicalizationError, argument_hash, canonicalize

EMAIL_VARIANTS = [
    "Manager@Example.com",
    "  manager@example.com",
    "manager@example.com  ",
    "\tMANAGER@EXAMPLE.COM\n",
    "manager@EXAMPLE.com",
]

NUMBER_VARIANTS = ["1", "1.0", "1.00", " 1 ", 1, 1.0, "1e0", "+1", "01"]

SQL_VARIANTS = [
    "SELECT name, id FROM customers WHERE id = 1",
    "select name,id from customers where id=1",
    "SELECT   name ,  id\nFROM\n  customers\nWHERE id = 1",
    "SELECT name, id FROM customers WHERE id = 1 -- trailing",
    "SELECT name, id /* inline */ FROM customers WHERE id = 1",
    "-- lead\nSELECT Name, ID FROM Customers WHERE ID = 1;",
    "SELECT name, id FROM customers WHERE id = 1;  ",
]

STRING_VARIANTS = [
    "Q3 report",
    "  Q3 report  ",
    "Q3 report\n",
    "Q3 report\r\n",
    "Q3 report",
]


def _assert_consistent(kind: ArgKind, variants: list[object]) -> None:
    assert len({canonicalize(v, kind) for v in variants}) == 1


def test_email_variants_hash_identically() -> None:
    _assert_consistent(ArgKind.EMAIL, list(EMAIL_VARIANTS))


def test_number_variants_hash_identically() -> None:
    _assert_consistent(ArgKind.NUMBER, list(NUMBER_VARIANTS))


def test_sql_variants_hash_identically() -> None:
    _assert_consistent(ArgKind.SQL, list(SQL_VARIANTS))


def test_string_variants_hash_identically() -> None:
    _assert_consistent(ArgKind.STRING, list(STRING_VARIANTS))


def test_unicode_normalization_forms_match() -> None:
    assert canonicalize("caf\u00e9", ArgKind.STRING) == canonicalize("cafe\u0301", ArgKind.STRING)


def test_negative_zero_is_zero() -> None:
    assert canonicalize("-0.0", ArgKind.NUMBER) == canonicalize(0, ArgKind.NUMBER) == "0"


SCHEMA = {"to": ArgKind.EMAIL, "subject": ArgKind.STRING, "limit": ArgKind.NUMBER}


def test_hash_consistent_across_100_call_variations() -> None:
    combos = list(itertools.product(EMAIL_VARIANTS, STRING_VARIANTS, NUMBER_VARIANTS))
    assert len(combos) >= 100
    hashes = {
        argument_hash("send_email", {"to": to, "subject": subject, "limit": limit}, SCHEMA)
        for to, subject, limit in combos
    }
    assert len(hashes) == 1


def test_argument_order_does_not_matter() -> None:
    a = argument_hash("t", {"to": "a@b.co", "subject": "s", "limit": 1}, SCHEMA)
    b = argument_hash("t", {"limit": 1, "subject": "s", "to": "a@b.co"}, SCHEMA)
    assert a == b


@pytest.mark.parametrize(
    ("kind", "a", "b"),
    [
        (ArgKind.EMAIL, "a@example.com", "b@example.com"),
        (ArgKind.NUMBER, "1", "1.5"),
        (ArgKind.STRING, "Q3 report", "Q4 report"),
        (ArgKind.SQL, "SELECT * FROM customers WHERE id = 1", "SELECT * FROM customers"),
        (ArgKind.SQL, "SELECT * FROM t WHERE name = 'Bob'", "SELECT * FROM t WHERE name = 'bob'"),
        (ArgKind.SQL, "SELECT * FROM a", "DELETE FROM a"),
    ],
)
def test_semantic_differences_change_the_hash(kind: ArgKind, a: str, b: str) -> None:
    assert canonicalize(a, kind) != canonicalize(b, kind)


def test_tool_name_and_arguments_are_bound_into_hash() -> None:
    args = {"to": "a@b.co", "subject": "s", "limit": 1}
    assert argument_hash("t1", args, SCHEMA) != argument_hash("t2", args, SCHEMA)
    changed = {**args, "to": "evil@b.co"}
    assert argument_hash("t1", args, SCHEMA) != argument_hash("t1", changed, SCHEMA)


@pytest.mark.parametrize(
    ("kind", "value"),
    [
        (ArgKind.EMAIL, "not-an-email"),
        (ArgKind.EMAIL, "a@b@c.com"),
        (ArgKind.EMAIL, "a b@c.com"),
        (ArgKind.EMAIL, 5),
        (ArgKind.NUMBER, "abc"),
        (ArgKind.NUMBER, "NaN"),
        (ArgKind.NUMBER, "Infinity"),
        (ArgKind.NUMBER, True),
        (ArgKind.STRING, 5),
        (ArgKind.SQL, "SELECT 1; DROP TABLE users"),
        (ArgKind.SQL, "SELECT FROM WHERE ((("),
        (ArgKind.SQL, ""),
        (ArgKind.SQL, None),
    ],
)
def test_malformed_arguments_fail_closed(kind: ArgKind, value: object) -> None:
    with pytest.raises(CanonicalizationError):
        canonicalize(value, kind)


def test_schema_mismatch_fails_closed() -> None:
    with pytest.raises(CanonicalizationError):
        argument_hash("t", {"to": "a@b.co"}, SCHEMA)
    with pytest.raises(CanonicalizationError):
        argument_hash("t", {"to": "a@b.co", "subject": "s", "limit": 1, "bcc": "x@y.z"}, SCHEMA)
