# ADR 02: Capability tokens and argument canonicalization

- Status: accepted

## Context

The tool service must only run calls the guard approved, bound to tool, canonicalized argument
hash, user and request id. Benign formatting differences must not invalidate a token, and
semantically different arguments must never share a hash.

## Decision

Tokens are short-lived (60 s) and single-use, signed with HMAC-SHA256 (`guard/capability.py`). The
verifier recomputes the argument hash from the arguments it receives and atomically consumes the
`jti`. Tier 1 stores `jti` values (and approvals) in SQLite behind a small interface; Postgres is a
deployment swap, not a design change. The tool service executes the canonicalized arguments, so
what was authorized is exactly what runs.

Arguments are canonicalized per declared kind in `guard/canonicalize.py`, then hashed with the
tool name (SHA-256 over sorted-key JSON):

| Kind | Rule |
| --- | --- |
| email | trim, lowercase, exactly one `@`, no whitespace |
| number | parsed as `Decimal`, normalized (`1`, `1.0`, `1e0` are equal), finite only, booleans rejected |
| string | Unicode NFC, line endings to `\n`, trim; inner whitespace is preserved |
| sql | parsed with sqlglot, exactly one statement, comments dropped, unquoted identifiers and keywords normalized; string literals keep their case |

Anything malformed, or any argument set that does not match the declared schema, raises
`CanonicalizationError` and the call is denied (fail closed).

## Spike 3 result

A 100+ combination variation set (email case and whitespace, numeric formats, SQL comments and
formatting, line endings, Unicode forms) hashes to a single value. Semantic changes (different
recipient, number, SQL predicate, literal case, statement type) produce different hashes.

## Consequences

SQL is canonicalized by parsing, so the dialect is sqlglot's default; a different database dialect
may need an explicit setting. Inner whitespace in strings is significant by design.
