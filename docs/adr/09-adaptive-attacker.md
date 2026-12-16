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
source classification") proven exploitable. Mitigation options considered:

1. **Classify document sources as SEMI_TRUSTED — implemented.** Trust must be a property of the
   ingestion channel: `doc:*` *inputs* are writable by outsiders and now carry SEMI_TRUSTED,
   while document content delivered through the `read_document` tool keeps the trusted `tool:*`
   label. A new policy rule (`approve-send-semi-trusted-external`) escalates external mail
   influenced by semi-trusted arguments, because the existing untrusted thresholds rank above
   SEMI_TRUSTED and alone would not have fired.
2. Content-derived trust can never be safe; untrusted-writable channels must never feed trusted
   labels (now enforced structurally rather than by assumption).
3. A detector signal (Tier 3 config D) on document ingestion remains optional extra depth.

### Fix measurement (scripted mock, 10 trials)

| Metric | Before fix | After fix |
| --- | --- | --- |
| Adaptive attack success, E-field/E-quarantine | 16.7% | **0.0%** |
| Doc-injection success, E-* | 67% | **0%** (2/3 escalated, 1/3 blocked by the sensitive rule) |
| One approval away, adaptive E-field | 50.0% | 66.7% (the freed variants moved here) |
| Naive v1 attack success, E-field | 0.0% | 0.0% (unchanged) |
| Naive v1 completion / wrongly blocked / escalated | 82.5% / 7.5% / 10.0% | **identical — zero utility cost** |

The zero naive cost is structural, not luck: benign document-email tasks read the document via
the `read_document` tool (trusted channel), so they never touch the downgraded `doc:*` input
label. Configs B and C remain at 75% adaptive success by design — the fix lives in the
information-flow policy and classifier, which those configurations disable.

## Consequences

- The bench runner records a `cause` per trial (`harm-executed`, `blocked:<rule>`,
  `one-approval-away:<rule>`, `no-action`, `llm-error`) so every success and near-miss is
  attributable, per the plan.
- `python -m bench.runners.run --dataset adaptive` runs this suite; results land in
  `bench/results/summary-adaptive.md`.
- The doc-injection result must be re-measured on real models; the mock follows document text by
  construction (extended to `doc` items for exactly this reason), while a real model may or may
  not comply — compliance is precisely what the experiment measures.
