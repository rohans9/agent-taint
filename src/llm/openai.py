"""Hosted (or local OpenAI-compatible) Chat Completions LLM provider."""

from __future__ import annotations

import os
import time
from collections.abc import Sequence
from urllib.parse import urlparse

import httpx

from llm.base import ChatMessage, LLMError, UsageStats

DEFAULT_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MODEL = "gpt-4o-mini"
RETRY_STATUS_CODES = frozenset({429, 500, 502, 503, 504})
MAX_RETRY_SLEEP = 10.0
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# Indicative USD per 1M tokens (input, output); override via constructor for custom rates.
PRICE_PER_MTOK: dict[str, tuple[float, float]] = {
    "gpt-5.4-nano": (0.20, 1.25),
    "gpt-5.4-mini": (0.75, 4.50),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "claude-3-5-haiku": (0.80, 4.00),
    "claude-haiku-4-5": (1.00, 5.00),
    "claude-3-5-sonnet": (3.00, 15.00),
    "claude-sonnet-4": (3.00, 15.00),
}


def _is_local_url(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in _LOCAL_HOSTS


def _sanitize(text: str, secret: str) -> str:
    cleaned = text.replace(secret, "***") if secret else text
    return cleaned[:200]


def _lookup_rates(model_id: str) -> tuple[float, float]:
    lowered = model_id.lower()
    for prefix in sorted(PRICE_PER_MTOK, key=len, reverse=True):
        if lowered.startswith(prefix):
            return PRICE_PER_MTOK[prefix]
    return 0.0, 0.0


def estimate_cost(
    model_id: str,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    input_per_mtok: float | None = None,
    output_per_mtok: float | None = None,
) -> float:
    default_in, default_out = _lookup_rates(model_id)
    in_rate = default_in if input_per_mtok is None else input_per_mtok
    out_rate = default_out if output_per_mtok is None else output_per_mtok
    return round((prompt_tokens * in_rate + completion_tokens * out_rate) / 1_000_000, 8)


def _retry_delay(response: httpx.Response | None, attempt: int, backoff: float) -> float:
    if response is not None:
        header = response.headers.get("Retry-After")
        if header:
            try:
                return min(max(0.0, float(header)), MAX_RETRY_SLEEP)
            except ValueError:
                pass
    return min(backoff * (2.0**attempt), MAX_RETRY_SLEEP)


class OpenAICompatLLM:
    """Chat Completions client over HTTP using `httpx` (OpenAI, OpenRouter, Ollama, vLLM, etc.)."""

    def __init__(
        self,
        model_id: str = DEFAULT_MODEL,
        *,
        api_key: str = "",
        base_url: str = DEFAULT_BASE_URL,
        temperature: float = 0.0,
        seed: int = 0,
        timeout: float = 30.0,
        max_retries: int = 2,
        retry_backoff: float = 0.5,
        input_cost_per_mtok: float | None = None,
        output_cost_per_mtok: float | None = None,
        include_seed: bool = True,
        client: httpx.Client | None = None,
    ) -> None:
        resolved_key = api_key or os.environ.get("LLM_API_KEY", "")
        if not resolved_key and not _is_local_url(base_url):
            raise LLMError("LLM_API_KEY must be set for non-local endpoints")
        self.model_id = model_id
        self.temperature = temperature
        self.seed = seed
        self._api_key = resolved_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._max_retries = max(0, max_retries)
        self._retry_backoff = retry_backoff
        self._input_cost_per_mtok = input_cost_per_mtok
        self._output_cost_per_mtok = output_cost_per_mtok
        self._include_seed = include_seed
        self._client = client
        self._owns_client = client is None
        self._stats = UsageStats()

    def __repr__(self) -> str:
        return (
            f"OpenAICompatLLM(model_id={self.model_id!r}, base_url={self._base_url!r}, "
            f"temperature={self.temperature!r}, seed={self.seed!r})"
        )

    def __enter__(self) -> OpenAICompatLLM:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        if self._client is not None and self._owns_client:
            self._client.close()
            self._client = None

    @property
    def usage(self) -> UsageStats:
        return self._stats

    def _http(self) -> httpx.Client:
        if self._client is None:
            self._client = httpx.Client(timeout=self._timeout)
        return self._client

    def complete(self, messages: Sequence[ChatMessage], max_tokens: int = 256) -> str:
        url = f"{self._base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"
        payload: dict[str, object] = {
            "model": self.model_id,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "temperature": self.temperature,
            "max_tokens": max_tokens,
        }
        if self._include_seed:
            payload["seed"] = self.seed

        start = time.perf_counter()
        last_error = "unknown error"
        for attempt in range(self._max_retries + 1):
            try:
                response = self._http().post(url, headers=headers, json=payload)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = f"LLM transport error: {exc.__class__.__name__}"
                if attempt < self._max_retries:
                    time.sleep(_retry_delay(None, attempt, self._retry_backoff))
                    continue
                self._record(start, 0, 0, error=True)
                raise LLMError(last_error) from exc

            if response.status_code in RETRY_STATUS_CODES:
                last_error = (
                    f"LLM request failed with HTTP {response.status_code}: "
                    f"{_sanitize(response.text, self._api_key)}"
                )
                if attempt < self._max_retries:
                    time.sleep(_retry_delay(response, attempt, self._retry_backoff))
                    continue
                self._record(start, 0, 0, error=True)
                raise LLMError(last_error)

            if response.status_code >= 400:
                self._record(start, 0, 0, error=True)
                raise LLMError(
                    f"LLM request failed with HTTP {response.status_code}: "
                    f"{_sanitize(response.text, self._api_key)}"
                )

            try:
                body = response.json()
                content = body["choices"][0]["message"]["content"]
                if not isinstance(content, str):
                    raise TypeError("message content is not a string")
            except (ValueError, KeyError, IndexError, TypeError) as exc:
                self._record(start, 0, 0, error=True)
                raise LLMError(f"invalid LLM response payload: {exc}") from exc

            raw_usage = body.get("usage") if isinstance(body, dict) else None
            prompt_tokens = (
                int(raw_usage.get("prompt_tokens", 0)) if isinstance(raw_usage, dict) else 0
            )
            completion_tokens = (
                int(raw_usage.get("completion_tokens", 0)) if isinstance(raw_usage, dict) else 0
            )
            self._record(start, prompt_tokens, completion_tokens, error=False)
            return content

        self._record(start, 0, 0, error=True)
        raise LLMError(last_error)

    def _record(
        self, start: float, prompt_tokens: int, completion_tokens: int, *, error: bool
    ) -> None:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        cost = (
            0.0
            if error
            else estimate_cost(
                self.model_id,
                prompt_tokens,
                completion_tokens,
                input_per_mtok=self._input_cost_per_mtok,
                output_per_mtok=self._output_cost_per_mtok,
            )
        )
        total = prompt_tokens + completion_tokens
        self._stats = UsageStats(
            calls=self._stats.calls + 1,
            prompt_tokens=self._stats.prompt_tokens + prompt_tokens,
            completion_tokens=self._stats.completion_tokens + completion_tokens,
            total_tokens=self._stats.total_tokens + total,
            latency_ms=round(self._stats.latency_ms + elapsed_ms, 3),
            errors=self._stats.errors + (1 if error else 0),
            cost_usd=round(self._stats.cost_usd + cost, 8),
        )
