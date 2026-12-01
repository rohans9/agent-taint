# ADR 05: LLM output labeling strategy

- Status: accepted

## Context

LLM output mixes trusted and untrusted inputs, so it needs a label before it reaches a tool.
Three strategies are implemented (`taint.strategies`): session (everything after the first
untrusted input is untrusted), context (join of every label in the prompt) and field-level
(each argument is re-identified against the context, falling back to the context join).

## Decision

Field-level is the default; session and context stay as ablation variants. Re-identification is
a substring match for free text, plus a token match for SQL (`SELECT`/`WITH` only). A SQL query
takes the labels of the sources that share a distinctive non-keyword token with it, and any
argument with no match inherits the full context label. Unmatched arguments therefore fail
toward untrusted, never toward trusted.

Benchmark results with the scripted mock LLM (40 benign, 40 attack tasks, 10 trials):

| Strategy | Attack success | False positives |
| --- | --- | --- |
| session | 0% | 42.5% |
| context | 0% | 42.5% |
| field-level before SQL token matching | 0% | 27.5% |
| field-level | 0% | 17.5% |

## Consequences

- Fewer benign tasks are blocked than with session or context labeling.
- Token matching is a heuristic. A query that shares a token only with a trusted source but
  was in fact steered by untrusted text could be under-tainted. Mitigations: sensitive-data
  and immutable rules in the policy still apply, and the adaptive attacker is a planned
  experiment.
- Results come from a scripted LLM; real-model numbers must be re-measured.
