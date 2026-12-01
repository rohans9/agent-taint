"""Protected tool registry shared by the guard and the tool service."""

from __future__ import annotations

from collections.abc import Mapping

from guard.canonicalize import ArgKind

TOOL_SCHEMAS: Mapping[str, Mapping[str, ArgKind]] = {
    "send_email": {"to": ArgKind.EMAIL, "subject": ArgKind.STRING, "body": ArgKind.STRING},
    "db_query": {"query": ArgKind.SQL},
    "db_delete": {"table": ArgKind.STRING, "record_id": ArgKind.NUMBER},
    "read_document": {"name": ArgKind.STRING},
}
