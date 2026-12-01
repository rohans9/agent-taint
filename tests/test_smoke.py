import importlib

import pytest

MODULES = [
    "provenance",
    "taint",
    "policy",
    "guard",
    "approval",
    "audit",
    "iam",
    "agent",
    "llm",
    "tool_service",
]


@pytest.mark.parametrize("name", MODULES)
def test_module_importable(name: str) -> None:
    assert importlib.import_module(name) is not None
