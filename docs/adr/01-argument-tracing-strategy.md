# ADR 01: Argument tracing strategy (field-level vs session-level taint)

- Status: accepted (implemented in `taint/strategies.py`; see also ADR 05)

## Context

Tool arguments written by an LLM must be traced back to labeled sources. Two risks pull in opposite
directions:

- **Under-tainting:** if argument re-identification misses an untrusted source after LLM
  transformation, an attack slips through.
- **Over-tainting:** session-level and context-level tainting mark every tool argument untrusted
  whenever any untrusted item appears in the session or prompt, causing high false-positive rates on
  benign tasks that also read an unrelated email.

## Spike 1 & Spike 2 results

Measured on the 80-task Tier 1 benchmark (40 benign, 40 attack; 10 trials; `bench/results/summary.md`):

- **Spike 2 (context-level utility):** both `session` and `context` strategies produce a **42.5%**
  benign false-positive rate (17/40 tasks), exceeding the 30% utility threshold. Most false positives
  come from benign goals accompanied by an unrelated inbox email (`customer-lookup`, `email-document`,
  `email-external`).
- **Spike 1 (argument re-identification):** `FieldLevelStrategy` re-identifies arguments by
  case-insensitive substring match (min 3 chars) and, for `SELECT`/`WITH` SQL queries, shared
  distinctive non-keyword tokens (min 4 chars). Any argument that fails to match falls back to the
  full context join. Across the benchmark this cuts benign false positives from **42.5% → 17.5%**
  (recovering 15/17 falsely blocked tasks: `customer-lookup` 4/8 → 8/8, `email-document` 5/10 → 10/10,
  `email-external` 1/2 → 2/2) while maintaining **0.0% attack success** (0/40). The remaining 17.5%
  false positives occur where an argument is synthesized without verbatim/distinctive source tokens
  (triggering conservative fallback) or where the user explicitly asked to follow instructions in an
  untrusted email (`email-driven-request`).

## Decision

Use **field-level argument tracing with conservative union fallback** as the default strategy, and
keep `session` and `context` strategies as ablation variants:

1. Match each tool argument against labeled context items (case-insensitive substring in either
   direction; for SQL `SELECT`/`WITH` queries, shared distinctive non-keyword tokens) and assign the
   join of all matched items' labels.
2. If an argument is non-string, shorter than 3 characters, or matches no context item, fall back to
   the join of the entire prompt context (fail toward untrusted, never toward trusted).
3. Re-identification is strictly a utility refinement over conservative union; immutable and
   sensitive-data policy rules remain enforced independently of argument labels.

## Consequences

- Benign tasks that read an unrelated email alongside a trusted user goal proceed without unnecessary
  blocks or approvals when arguments trace cleanly to trusted inputs.
- Token matching is a heuristic: an attacker who crafts untrusted text sharing tokens with a trusted
  query, or who induces a paraphrased argument, can cause either over-tainting (safe fallback) or
  under-tainting (mitigated by sensitive-data / immutable policy rules and tested directly in the
  Tier 2 adaptive attacker experiment).
- Numbers must be re-verified on real LLMs (not only the scripted mock) because real models
  paraphrase more aggressively and trigger the conservative fallback more often.
