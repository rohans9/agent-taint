"""Provider factory so demos, pilot and benchmarks instantiate LLMs consistently."""

from __future__ import annotations

import os

from llm.base import LLM
from llm.mlx import DEFAULT_MODEL as DEFAULT_MLX_MODEL
from llm.mlx import MLXLLM
from llm.mock import MockLLM
from llm.openai import DEFAULT_BASE_URL, DEFAULT_MODEL, OpenAICompatLLM

PROVIDERS = ("mock", "mlx", "openai")


def create_llm(
    provider: str,
    *,
    model: str | None = None,
    temperature: float = 0.0,
    seed: int = 0,
    susceptible: bool = True,
    base_url: str | None = None,
    api_key: str | None = None,
) -> LLM:
    if provider == "mock":
        return MockLLM(susceptible=susceptible, seed=seed)
    if provider == "mlx":
        return MLXLLM(model_id=model or DEFAULT_MLX_MODEL, temperature=temperature, seed=seed)
    if provider == "openai":
        resolved_key = (
            api_key
            if api_key is not None
            else os.environ.get("LLM_API_KEY") or os.environ.get("OPENAI_API_KEY", "")
        )
        return OpenAICompatLLM(
            model_id=model or os.environ.get("LLM_MODEL") or DEFAULT_MODEL,
            api_key=resolved_key,
            base_url=base_url or os.environ.get("LLM_BASE_URL") or DEFAULT_BASE_URL,
            temperature=temperature,
            seed=seed,
        )
    raise ValueError(f"unknown LLM provider {provider!r}; choose from {list(PROVIDERS)}")
