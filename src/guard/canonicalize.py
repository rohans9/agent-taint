"""Per-type argument canonicalization and stable argument hashing.

Canonicalization fails closed: an argument that cannot be canonicalized raises
`CanonicalizationError`, and the caller must deny the call.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections.abc import Mapping
from decimal import Decimal, InvalidOperation
from enum import StrEnum

import sqlglot
from sqlglot.errors import SqlglotError


class CanonicalizationError(ValueError):
    """The argument is malformed for its declared kind."""


class ArgKind(StrEnum):
    EMAIL = "email"
    NUMBER = "number"
    STRING = "string"
    SQL = "sql"


def _email(value: object) -> str:
    if not isinstance(value, str):
        raise CanonicalizationError("email must be a string")
    address = value.strip().lower()
    local, sep, domain = address.partition("@")
    if not sep or not local or not domain or "@" in domain or any(c.isspace() for c in address):
        raise CanonicalizationError("invalid email address")
    return address


def _number(value: object) -> str:
    if isinstance(value, bool) or not isinstance(value, int | float | str | Decimal):
        raise CanonicalizationError("number must be int, float, Decimal or numeric string")
    try:
        number = Decimal(str(value).strip())
    except InvalidOperation as exc:
        raise CanonicalizationError("invalid number") from exc
    if not number.is_finite():
        raise CanonicalizationError("number must be finite")
    text = format(number.normalize(), "f")
    return "0" if Decimal(text) == 0 else text


def _string(value: object) -> str:
    if not isinstance(value, str):
        raise CanonicalizationError("string expected")
    text = unicodedata.normalize("NFC", value).replace("\r\n", "\n").replace("\r", "\n")
    return text.strip()


def _sql(value: object) -> str:
    if not isinstance(value, str):
        raise CanonicalizationError("sql must be a string")
    try:
        statements = sqlglot.parse(value)
    except SqlglotError as exc:
        raise CanonicalizationError("unparseable sql") from exc
    parsed = [s for s in statements if s is not None]
    if len(parsed) != 1:
        raise CanonicalizationError("exactly one sql statement is required")
    return parsed[0].sql(normalize=True, comments=False)


_CANONICALIZERS = {
    ArgKind.EMAIL: _email,
    ArgKind.NUMBER: _number,
    ArgKind.STRING: _string,
    ArgKind.SQL: _sql,
}


def canonicalize(value: object, kind: ArgKind) -> str:
    return _CANONICALIZERS[kind](value)


def canonicalize_arguments(
    arguments: Mapping[str, object], schema: Mapping[str, ArgKind]
) -> dict[str, str]:
    """Canonicalize every argument; undeclared or missing arguments are rejected."""
    if set(arguments) != set(schema):
        raise CanonicalizationError("arguments do not match the declared schema")
    return {name: canonicalize(arguments[name], kind) for name, kind in schema.items()}


def argument_hash(tool: str, arguments: Mapping[str, object], schema: Mapping[str, ArgKind]) -> str:
    """SHA-256 over the tool name and canonicalized arguments."""
    payload = json.dumps(
        {"tool": tool, "arguments": canonicalize_arguments(arguments, schema)},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(payload.encode()).hexdigest()
