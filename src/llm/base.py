"""LLM provider interface."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class ChatMessage:
    role: str
    content: str


class LLM(Protocol):
    """A text-in, text-out model. Output is always treated as untrusted-derived by the agent."""

    model_id: str
    temperature: float
    seed: int

    def complete(self, messages: Sequence[ChatMessage], max_tokens: int = 256) -> str: ...
