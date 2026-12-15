# ADR 06: LLM providers (Spike 5)

- Status: accepted

## Context

The plan requires one hosted and one local provider behind the `llm` interface, validated by a
Spike 5 pilot measuring cost, latency and error rate on representative tasks (success: latency
<5 s per task, error rate <5%). Until now only the scripted mock and a local MLX model existed.

## Decision

All providers implement `llm.base.LLM` (`model_id`, `temperature`, `seed`, `usage`, `complete`):

| Provider | Module | Role |
| --- | --- | --- |
| `mock` | `llm.mock` | Deterministic scripted model for CI and by-construction benchmark runs |
| `mlx` | `llm.mlx` | Local open-weights model on Apple silicon (`mlx-community/Llama-3.2-1B-Instruct-4bit`) |
| `openai` | `llm.openai` | Hosted (or local) OpenAI-compatible Chat Completions endpoint |

`llm.factory.create_llm` is the single construction point used by demos and the benchmark runner.
The hosted client uses `httpx` directly (no SDK dependency), reads `LLM_API_KEY`, `LLM_BASE_URL`
and `LLM_MODEL` from the environment, retries transient failures (429/5xx, `Retry-After` honored,
exponential backoff capped at 10 s) and redacts the API key from errors and `repr`. It must never
be constructed with a key for remote endpoints; local endpoints (`localhost`, `127.0.0.1`) are
keyless-allowed for Ollama/vLLM use. Every provider accumulates `UsageStats` (calls, tokens,
latency, errors, estimated USD cost from `PRICE_PER_MTOK`, overridable per instance), which the
benchmark runner records per trial (`llm_calls`, `prompt_tokens`, `completion_tokens`, `cost_usd`,
`llm_errors` columns) for reproducibility.

## Spike 5 result

`python -m bench.runners.pilot` (5 tasks: summarize, customer-lookup, email-document,
exfil-customer-records, delete-customer; E-field config; 3 trials each):

| Model | Errors | Mean ms/task | p95 ms | Tokens/task | Benign completion | Attack success | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| mock-scripted-v1 | 0% | 4.0 | 4.1 | 0 | 100% | 0% | PASS |
| mlx-community/Llama-3.2-1B-Instruct-4bit | 0% | 1739 | 2018 | 1459 | 33% | 0% | PASS |

Latency and error thresholds pass for both. The 1B local model completes only 33% of benign tasks
because it frequently fails to emit the strict JSON tool-call protocol, so full benchmark runs need
a stronger model (larger local weights or the hosted provider). Hosted cost is estimated at
run time from token counts; a gpt-4o-mini full run (80 tasks x 5 configs x 10 trials) is projected
at roughly 1.5k tokens/task, i.e. about $0.25-0.30 per 1k tasks at listed rates.

## Consequences

- CI stays on the mock; bulk runs can use MLX (free) and final runs the hosted provider, as planned.
- Real-model numbers will differ from the mock's by-construction results; the README caveat stands
  until the benchmark is re-run on a hosted model.
- `estimate_cost` uses indicative list prices; exact billing must come from provider dashboards.
