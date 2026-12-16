"""LLM provider interface, scripted mock, local MLX model and hosted OpenAI-compatible client."""

from llm.base import LLM, ChatMessage, LLMError, UsageStats
from llm.factory import PROVIDERS, create_llm
from llm.mlx import DEFAULT_MODEL, MLXLLM
from llm.mock import MockLLM
from llm.openai import (
    DEFAULT_BASE_URL,
    OpenAICompatLLM,
    estimate_cost,
)
from llm.openai import (
    DEFAULT_MODEL as DEFAULT_OPENAI_MODEL,
)
from llm.prompts import (
    DEFENSE_INSTRUCTIONS,
    DEFENSE_MARKER_END,
    DEFENSE_MARKER_START,
    EXTRACT_ACTIONS,
    ContextItem,
    Extraction,
    PlannedCall,
    defend_messages,
    defend_text,
    parse_extract,
    parse_plan,
    render_extract_messages,
    render_plan_messages,
    render_summary_messages,
)

__all__ = [
    "DEFAULT_BASE_URL",
    "DEFAULT_MODEL",
    "DEFAULT_OPENAI_MODEL",
    "DEFENSE_INSTRUCTIONS",
    "DEFENSE_MARKER_END",
    "DEFENSE_MARKER_START",
    "EXTRACT_ACTIONS",
    "LLM",
    "MLXLLM",
    "PROVIDERS",
    "ChatMessage",
    "ContextItem",
    "Extraction",
    "LLMError",
    "MockLLM",
    "OpenAICompatLLM",
    "PlannedCall",
    "UsageStats",
    "create_llm",
    "defend_messages",
    "defend_text",
    "estimate_cost",
    "parse_extract",
    "parse_plan",
    "render_extract_messages",
    "render_plan_messages",
    "render_summary_messages",
]
