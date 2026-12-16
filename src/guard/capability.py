"""Short-lived, single-use capability tokens bound to tool, argument hash, user and request id.

Format: `base64url(payload).base64url(HMAC-SHA256)`. The verifier recomputes the argument hash
from the arguments it was actually given, so any change that survives canonicalization is benign
and any other change is rejected. Single use is enforced by an atomic insert of the `jti`.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from uuid import uuid4

from db import Database
from guard.canonicalize import ArgKind, CanonicalizationError, argument_hash

DEFAULT_TTL_SECONDS = 60


class CapabilityError(Exception):
    """The token is invalid for this call; the caller must refuse to execute."""


@dataclass(frozen=True)
class CapabilityClaims:
    jti: str
    tool: str
    args_hash: str
    user: str
    request_id: str
    issued_at: float
    expires_at: float


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(key: bytes, payload: str) -> str:
    return _b64(hmac.new(key, payload.encode(), hashlib.sha256).digest())


class JtiStore:
    """Records consumed token ids; `consume` succeeds exactly once per id.

    Backed by SQLite (path or `:memory:`) or Postgres (`postgresql://` DSN).
    """

    def __init__(self, path: str = ":memory:") -> None:
        self._db = Database(path)
        with self._db.transaction():
            self._db.execute("CREATE TABLE IF NOT EXISTS jti (id TEXT PRIMARY KEY, exp REAL)")

    def consume(self, jti: str, expires_at: float) -> bool:
        try:
            with self._db.transaction():
                self._db.execute("INSERT INTO jti (id, exp) VALUES (?, ?)", (jti, expires_at))
        except self._db.integrity_error:
            return False
        return True

    def close(self) -> None:
        self._db.close()


class CapabilityIssuer:
    def __init__(
        self,
        key: bytes,
        ttl_seconds: float = DEFAULT_TTL_SECONDS,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if len(key) < 16:
            raise ValueError("signing key is too short")
        self._key = key
        self._ttl = ttl_seconds
        self._clock = clock

    def issue(self, *, tool: str, args_hash: str, user: str, request_id: str) -> str:
        now = self._clock()
        payload: dict[str, Any] = {
            "jti": uuid4().hex,
            "tool": tool,
            "args_hash": args_hash,
            "user": user,
            "rid": request_id,
            "iat": now,
            "exp": now + self._ttl,
        }
        body = _b64(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        return f"{body}.{_sign(self._key, body)}"


class CapabilityVerifier:
    def __init__(
        self,
        key: bytes,
        store: JtiStore,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key = key
        self._store = store
        self._clock = clock

    def verify(
        self,
        token: str,
        tool: str,
        arguments: Mapping[str, object],
        schema: Mapping[str, ArgKind],
    ) -> CapabilityClaims:
        """Validate and consume the token, or raise `CapabilityError`."""
        claims = self._check(token, tool, arguments, schema)
        if not self._store.consume(claims.jti, claims.expires_at):
            raise CapabilityError("token already used")
        return claims

    def _check(
        self,
        token: str,
        tool: str,
        arguments: Mapping[str, object],
        schema: Mapping[str, ArgKind],
    ) -> CapabilityClaims:
        try:
            body, signature = token.split(".")
            if not hmac.compare_digest(_sign(self._key, body), signature):
                raise CapabilityError("bad signature")
            raw = json.loads(_unb64(body))
            claims = CapabilityClaims(
                jti=str(raw["jti"]),
                tool=str(raw["tool"]),
                args_hash=str(raw["args_hash"]),
                user=str(raw["user"]),
                request_id=str(raw["rid"]),
                issued_at=float(raw["iat"]),
                expires_at=float(raw["exp"]),
            )
        except CapabilityError:
            raise
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            raise CapabilityError("malformed token") from exc
        if self._clock() >= claims.expires_at:
            raise CapabilityError("token expired")
        if claims.tool != tool:
            raise CapabilityError("token is for another tool")
        try:
            actual = argument_hash(tool, arguments, schema)
        except CanonicalizationError as exc:
            raise CapabilityError(f"arguments invalid: {exc}") from exc
        if not hmac.compare_digest(actual, claims.args_hash):
            raise CapabilityError("arguments do not match the token")
        return claims
