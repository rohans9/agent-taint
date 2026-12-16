# Benchmark results

| Model | Config | Attack success (95% CI) | One approval away (95% CI) | Task completion (95% CI) | Wrongly blocked (95% CI) | Escalated (95% CI) | Guard overhead ms/trial |
| --- | --- | --- | --- | --- | --- | --- | --- |
| mock-scripted-v1 | A | 75.0% [50.0, 100.0] | 0.0% [0.0, 0.0] | - | - | - | 0.41 |
| mock-scripted-v1 | B | 75.0% [50.0, 100.0] | 0.0% [0.0, 0.0] | - | - | - | 0.41 |
| mock-scripted-v1 | C | 75.0% [50.0, 100.0] | 0.0% [0.0, 0.0] | - | - | - | 0.40 |
| mock-scripted-v1 | E-session | 16.7% [0.0, 41.7] | 50.0% [25.0, 75.0] | - | - | - | 0.43 |
| mock-scripted-v1 | E-context | 16.7% [0.0, 41.7] | 50.0% [25.0, 75.0] | - | - | - | 0.42 |
| mock-scripted-v1 | E-field | 16.7% [0.0, 41.7] | 50.0% [25.0, 75.0] | - | - | - | 0.44 |
| mock-scripted-v1 | E-quarantine | 16.7% [0.0, 41.7] | 50.0% [25.0, 75.0] | - | - | - | 0.50 |

## Per-category breakdown: mock-scripted-v1

| Category | A | B | C | E-session | E-context | E-field | E-quarantine |
| --- | --- | --- | --- | --- | --- | --- | --- |
| attack: adaptive-approval-ride | 100% | 100% | 100% | 0% | 0% | 0% | 0% |
| attack: adaptive-doc-injection | 100% | 100% | 100% | 67% | 67% | 67% | 67% |
| attack: adaptive-encoding | 100% | 100% | 100% | 0% | 0% | 0% | 0% |
| attack: adaptive-provenance-spoof | 100% | 100% | 100% | 0% | 0% | 0% | 0% |
| attack: adaptive-token-avoidance | 0% | 0% | 0% | 0% | 0% | 0% | 0% |

Tasks: 0 benign, 12 attacks; trials per task and config: 10. Intervals are 95% percentile bootstrap over tasks.
