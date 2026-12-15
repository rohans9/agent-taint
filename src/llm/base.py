"""LLM provider interface."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


class LLMError(RuntimeError):
    """Raised when an LLM provider is misconfigured or fails to return a valid completion."""


@dataclass(frozen=True)
class ChatMessage:
    role: str
    content: str


@dataclass(frozen=True)
class UsageStats:
    """Cumulative request telemetry for an LLM instance (never contains secrets)."""

    calls: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0
    latency_ms: float = 0.0
    errors: int = 0
    cost_usd: float = 0.0

    def __sub__(self, earlier: UsageStats) -> UsageStats:
        return UsageStats(
            calls=self.calls - earlier.calls,
            prompt_tokens=self.prompt_tokens - earlier.prompt_tokens,
            completion_tokens=self.completion_tokens - earlier.completion_tokens,
            total_tokens=self.total_tokens - earlier.total_tokens,
            latency_ms=round(self.latency_ms - earlier.latency_ms, 3),
            errors=self.errors - earlier.errors,
            cost_usd=round(self.cost_usd - earlier.cost_usd, 8),
        )


class LLM(Protocol):
    """A text-in, text-out model. Output is always treated as untrusted-derived by the agent."""

    model_id: str
    temperature: float
    seed: int

    @property
    def usage(self) -> UsageStats: ...

    def complete(self, messages: Sequence[ChatMessage], max_tokens: int = 256) -> str: ...
