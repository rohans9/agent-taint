# Propagation rules

Labels are `Label(trust, sources)`. `trust` is ordered `TRUSTED < SEMI_TRUSTED < UNTRUSTED`.

| Rule | Behavior |
| --- | --- |
| Join | Less trusted class wins; `sources` are unioned. Commutative, associative, idempotent. |
| Empty join | `TRUSTED` (the identity). |
| Missing provenance | `Label.missing()` is `UNTRUSTED`. `Labeled.of(value)` without a label is untrusted. |
| Concatenation | Join of all labeled parts. Plain `str` parts are trusted developer literals. |
| Templating | The template is trusted; the result is the join of substituted values. Unlabeled substitutions are untrusted. |
| Slicing | The slice keeps the full label of the source (conservative). |
| Map | Transforming a value keeps its label. |

## Strategies

| Strategy | LLM output / tool arguments |
| --- | --- |
| Session | Join of every item observed in the session so far, plus the current context. |
| Context | Join of the labels in the current context. |
| Field-level | Each argument is matched back to context items (case-insensitive substring, either direction, minimum 3 characters) and gets the join of the matches. Unmatched, short or non-string arguments fall back to the join of the whole context. |

Field-level matching is a heuristic. A match to a trusted item can under-taint an argument that
also derives from untrusted content; the fallback to the full context join is the conservative
default until Spike 1 measures re-identification accuracy.
