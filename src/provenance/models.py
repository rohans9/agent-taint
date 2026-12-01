"""Trust classes and provenance records."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from enum import IntEnum
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field


class TrustClass(IntEnum):
    """Ordered trust levels; a higher value is less trusted."""

    TRUSTED = 0
    SEMI_TRUSTED = 1
    UNTRUSTED = 2


def content_hash(content: str | bytes) -> str:
    data = content.encode() if isinstance(content, str) else content
    return hashlib.sha256(data).hexdigest()


class ProvenanceRecord(BaseModel):
    """Immutable evidence of where a piece of content came from.

    Only the content hash is stored, never the content itself.
    """

    model_config = ConfigDict(frozen=True)

    object_id: str = Field(default_factory=lambda: uuid4().hex)
    source: str
    trust: TrustClass
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))
    tool: str | None = None
    content_hash: str
    source_confidence: float = Field(default=1.0, ge=0.0, le=1.0)

    @classmethod
    def create(
        cls,
        content: str | bytes,
        source: str,
        trust: TrustClass,
        tool: str | None = None,
        source_confidence: float = 1.0,
    ) -> ProvenanceRecord:
        return cls(
            source=source,
            trust=trust,
            tool=tool,
            content_hash=content_hash(content),
            source_confidence=source_confidence,
        )
