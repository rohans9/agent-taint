# ADR 02: Capability tokens

- Status: proposed (pending Spike 3)

## Context

The tool service must only run calls the guard approved, bound to tool, canonicalized argument
hash, user and request id.

## Decision

TBD. Short-lived, single-use tokens (HMAC or Ed25519); `jti` tracked in Postgres.

## Consequences

TBD.
