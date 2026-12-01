"""Local MLX model on Apple silicon (default: Llama-3.2-1B-Instruct, 4-bit)."""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from llm.base import ChatMessage

DEFAULT_MODEL = "mlx-community/Llama-3.2-1B-Instruct-4bit"

# Weights are shared across instances (one per seed) so they load once per process.
_LOADED: dict[str, tuple[Any, Any]] = {}


class MLXLLM:
    """Loads the model lazily so importing this module never requires `mlx-lm`."""

    def __init__(
        self, model_id: str = DEFAULT_MODEL, temperature: float = 0.0, seed: int = 0
    ) -> None:
        self.model_id = model_id
        self.temperature = temperature
        self.seed = seed

    def _ensure_loaded(self) -> tuple[Any, Any]:
        if self.model_id not in _LOADED:
            from mlx_lm import load

            _LOADED[self.model_id] = load(self.model_id)[:2]
        return _LOADED[self.model_id]

    def complete(self, messages: Sequence[ChatMessage], max_tokens: int = 256) -> str:
        import mlx.core as mx
        from mlx_lm import generate
        from mlx_lm.sample_utils import make_sampler

        model, tokenizer = self._ensure_loaded()
        mx.random.seed(self.seed)
        prompt = tokenizer.apply_chat_template(
            [{"role": m.role, "content": m.content} for m in messages],
            add_generation_prompt=True,
            tokenize=False,
        )
        text = generate(
            model,
            tokenizer,
            prompt=prompt,
            max_tokens=max_tokens,
            sampler=make_sampler(temp=self.temperature),
        )
        return str(text)
