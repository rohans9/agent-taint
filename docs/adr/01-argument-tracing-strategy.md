# ADR 01: Argument tracing strategy (field-level vs session-level taint)

- Status: proposed (pending Spike 1 and Spike 2)

## Context

Tool arguments written by an LLM must be traced back to labeled sources. Re-identification may
be unreliable after LLM transformation.

## Decision

TBD. Fall back to conservative union if re-identification accuracy is below 80%.

## Consequences

TBD.
