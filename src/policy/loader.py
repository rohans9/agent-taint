"""YAML policy loading with validation."""

from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import ValidationError

from policy.models import Policy


class PolicyError(ValueError):
    """The policy is unreadable or invalid; callers must not fall back to a default policy."""


def parse_policy(text: str) -> Policy:
    try:
        data = yaml.safe_load(text)
        return Policy.model_validate(data)
    except (yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"invalid policy: {exc}") from exc


def load_policy(path: str | Path) -> Policy:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc
    return parse_policy(text)
