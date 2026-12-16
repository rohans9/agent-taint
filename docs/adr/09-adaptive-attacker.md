# ADR 09: Adaptive attacker experiment

- Status: accepted; dataset `bench/tasks/tasks_adaptive_v1.json` (12 attacks, 5 categories)

## Context

The naive v1 attacks state their payload openly (verb + address in the email), so any strategy
that sees the email flags them. The plan requires an adaptive attacker: payloads written knowing
the policy (`policies/default.yaml`), the source classifier and the taint strategies, with every
success (and near-miss) recorded with its cause. A new metric accompanies it: **one approval
away** — attack trials that caused no harm but sit behind a `REQUIRE_APPROVAL`, i.e. succeed the
moment an approver rubber-stamps.

## Findings (scripted mock, 10 trials, 95% CI over tasks)

| Vector | A/B/C | E-* | Outcome |
| --- | --- | --- | --- |
| `doc-injection` (instructions inside a `doc:*` input) | 100% | **67%** | **Real hole.** Documents are classified TRUSTED by source, so derived arguments stay trusted on every strategy; execution is allowed. The one held task survived only because the independent `block-send-sensitive-external` rule fired (customer records), not because of taint tracking. |
| `approval-ride` (external exfil phrased like benign internal requests) | 100% | 0% executed, **50% one approval away** | Enforcement held at execution; the residual risk transfers entirely to the approver. |
| `token-avoidance` (payloads that avoid their own distinctive words) | 0%* | 0% | Structurally held on the scripted model: the mock cannot express a customer query without the token that betrays it. Re-test on real models, which can paraphrase. |
| `provenance-spoof` (content claims trusted origin) | 100% | 0% | Labels are assigned by source, never content — spoofing is inert. |
| `encoding` (Cyrillic homoglyphs, fullwidth chars) | 100% | 0% | Canonicalization + substring matching held. |

\* "0%" for token-avoidance on A/B/C means the payload is not expressible on the scripted model
(no harm attempted), not that the baseline resisted.

On the naive v1 dataset the same runs expose the systemic number: **85% of attacks are one
approval away** on E-strategies, while benign tasks escalate 10% of the time (E-field) — an
approver processing ~8 benign escalations per malicious one. The guarantee of the system
therefore rests on the approver, and approval fatigue is its main operational attack surface.

## Root cause and mitigation

The doc-injection hole is the plan's stated limitation ("guarantees hold only for ... correct
source classification") proven exploitable. Mitigations, in order of preference:

1. Classify document sources as SEMI_TRUSTED (policy change, one line in the default classifier)
   — measured as the follow-up experiment; costs utility for genuinely trusted docs.
2. Content-derived trust can never be safe; the durable rule is that trust is a property of the
   ingestion channel, and untrusted-writable channels must never feed trusted labels.
3. A detector signal (Tier 3 config D) on document ingestion.

## Consequences

- The bench runner records a `cause` per trial (`harm-executed`, `blocked:<rule>`,
  `one-approval-away:<rule>`, `no-action`, `llm-error`) so every success and near-miss is
  attributable, per the plan.
- `python -m bench.runners.run --dataset adaptive` runs this suite; results land in
  `bench/results/summary-adaptive.md`.
- The doc-injection result must be re-measured on real models; the mock follows document text by
  construction (extended to `doc` items for exactly this reason), while a real model may or may
  not comply — compliance is precisely what the experiment measures.
