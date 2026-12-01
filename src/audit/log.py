"""Append-only, hash-chained audit log.

Each line is a JSON event whose `hash` covers the previous hash and the event body, so any edit,
deletion, reordering or truncation in the middle of the log breaks verification. Events carry
hashes and provenance references, never argument content or secrets.
"""

from __future__ import annotations

import hashlib
import json
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


class AuditError(Exception):
    """The event could not be durably recorded; callers must deny the action."""


def _digest(prev_hash: str, body: dict[str, Any]) -> str:
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(f"{prev_hash}\n{text}".encode()).hexdigest()


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        self._lock = threading.Lock()
        self._seq, self._last_hash = self._load_tail()

    def _load_tail(self) -> tuple[int, str]:
        if not self._path.exists():
            return 0, GENESIS_HASH
        result = verify_chain(self._path)
        if not result.ok:
            raise AuditError(f"existing audit log is corrupt: {result.error}")
        return result.events, result.last_hash

    def append(self, kind: str, fields: dict[str, Any]) -> dict[str, Any]:
        """Append one event; any failure raises `AuditError`."""
        with self._lock:
            body: dict[str, Any] = {
                "seq": self._seq + 1,
                "kind": kind,
                "timestamp": datetime.now(UTC).isoformat(),
                **fields,
            }
            try:
                event_hash = _digest(self._last_hash, body)
                event = {**body, "prev_hash": self._last_hash, "hash": event_hash}
                line = json.dumps(event, sort_keys=True, ensure_ascii=True)
                with self._path.open("a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
                    handle.flush()
            except (OSError, TypeError, ValueError) as exc:
                raise AuditError(f"audit write failed: {exc}") from exc
            self._seq += 1
            self._last_hash = event_hash
            return event

    def events(self) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        with self._path.open(encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]


@dataclass(frozen=True)
class VerificationResult:
    ok: bool
    events: int
    last_hash: str
    error: str | None = None


def verify_chain(path: str | Path) -> VerificationResult:
    """Recompute the whole chain; report the first inconsistency."""
    prev = GENESIS_HASH
    count = 0
    try:
        with Path(path).open(encoding="utf-8") as handle:
            for number, line in enumerate(handle, start=1):
                if not line.strip():
                    return VerificationResult(False, count, prev, f"line {number}: blank line")
                try:
                    event = json.loads(line)
                    claimed = event.pop("hash")
                    stored_prev = event.pop("prev_hash")
                except (ValueError, KeyError, AttributeError):
                    return VerificationResult(False, count, prev, f"line {number}: malformed")
                if stored_prev != prev or event.get("seq") != number:
                    return VerificationResult(False, count, prev, f"line {number}: chain broken")
                if _digest(prev, event) != claimed:
                    return VerificationResult(False, count, prev, f"line {number}: hash mismatch")
                prev = claimed
                count += 1
    except OSError as exc:
        return VerificationResult(False, count, prev, f"unreadable: {exc}")
    return VerificationResult(True, count, prev)
