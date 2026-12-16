# ADR 08: Quarantined extraction

- Status: accepted

## Context

Field-level taint (ADR 01) leaves raw untrusted text in the planner's context and relies on
argument re-identification, a heuristic that real (non-scripted) models can defeat by
paraphrasing. The project details specify a stricter granularity variant: an isolated LLM call
reads untrusted content and may only return schema-constrained values, so the privileged planner
never sees the raw text.

## Decision

`TaintAgent(quarantine=True)` changes the flow, not just the labels:

1. In `_retrieve`, every input whose source classifies as non-trusted is handled by an isolated
   extraction LLM call (`render_extract_messages`) — the only call that sees raw untrusted text.
   The raw entry never enters the agent context.
2. The reply is parsed by `llm.prompts.parse_extract` and clamped to a strict schema: a list of
   at most `MAX_ACTIONS` (3) items, each `{action: enum of 5, target: email-or-empty, topic:
   ≤8 words / ≤120 chars}`. Unknown actions are dropped, invalid targets emptied, over-long
   topics truncated; a bare single-action object is tolerated. Anything unparseable yields an
   empty extraction (fail closed).
3. The planner's context contains only the goal, trusted items and the extraction entries; the
   summarize step summarizes extraction topics, not raw text. Argument labels come from the same
   field-level strategy applied to that sanitized context — an argument matching only trusted
   items stays trusted without depending on re-identification against a raw email.

Extractions inherit the source's untrusted label, so policy enforcement is unchanged: an attack
that steers through the typed channel still produces untrusted-derived arguments and is blocked
or escalated exactly as before. The guarantee added here is structural — influence is capped by
schema capacity (no free-text payload can reach the planner) — not a different decision boundary.

## Benchmark result (scripted mock)

E-quarantine (config `E-quarantine`, field strategy over the sanitized context) is identical to
E-field: attack success 0.0%, task completion 82.5%, false positives 17.5%. Expected: the
scripted extractor faithfully passes intents through the typed channel, so the decision boundary
does not move. The differentiation shows only on real models, where paraphrasing breaks
substring re-identification but cannot smuggle free text past the schema. This mirrors the
Config C caveat: by-construction numbers demonstrate enforcement structure, not model behavior.

## Consequences

- Multi-step intents survive via the action list; the 3-action cap is a capacity bound, and
  truncation beyond it is the documented degradation (fail toward less influence).
- One extra LLM call per untrusted item per run: measured in the CSV `llm_calls` column; at
  gpt-4o-mini rates this roughly doubles the per-task token cost for email-bearing tasks.
- The extraction prompt itself is an injection surface for *extraction-only* manipulation: the
  worst case is attacker-chosen typed values within the schema, which the label + policy layer
  still governs.
- `db_query` topics carry SQL fragments as ≤8-word topics; query canonicalization (ADR 02) is
  unaffected because it applies to the planner's actual argument, not the extraction.
