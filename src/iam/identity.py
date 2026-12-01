"""Identity: JWT validation, role extraction and a mock identity provider.

`IdentityVerifier` is the adapter seam; a Keycloak/JWKS verifier can replace `JWTVerifier`
without touching the guard. Verification fails closed with `IdentityError`.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

import jwt


class Role(StrEnum):
    EMPLOYEE = "employee"
    MANAGER = "manager"
    SECURITY_ADMIN = "security_admin"
    SYSTEM_ADMIN = "system_admin"


class IdentityError(Exception):
    """The token is missing, malformed, forged, expired or for another audience."""


@dataclass(frozen=True)
class Identity:
    user_id: str
    roles: frozenset[str]


class IdentityVerifier(Protocol):
    def verify(self, token: str) -> Identity: ...


class JWTVerifier:
    """Validates signature, expiry, issuer and audience; the algorithm list is pinned."""

    def __init__(
        self,
        key: str | bytes,
        issuer: str,
        audience: str,
        algorithms: tuple[str, ...] = ("HS256",),
    ) -> None:
        self._key = key
        self._issuer = issuer
        self._audience = audience
        self._algorithms = list(algorithms)

    def verify(self, token: str) -> Identity:
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=self._algorithms,
                audience=self._audience,
                issuer=self._issuer,
                options={"require": ["exp", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise IdentityError(f"invalid token: {exc}") from exc
        subject = claims["sub"]
        roles = claims.get("roles", [])
        if not isinstance(subject, str) or not subject:
            raise IdentityError("invalid subject")
        if not isinstance(roles, list) or not all(isinstance(r, str) for r in roles):
            raise IdentityError("invalid roles claim")
        return Identity(subject, frozenset(roles))


class MockIdentityProvider:
    """Simple JWT signer standing in for Keycloak in Tier 1."""

    def __init__(
        self,
        key: str | bytes,
        issuer: str,
        audience: str,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._key = key
        self._issuer = issuer
        self._audience = audience
        self._clock = clock

    def issue(self, user_id: str, roles: Iterable[str], ttl_seconds: int = 3600) -> str:
        now = int(self._clock())
        claims = {
            "sub": user_id,
            "roles": sorted(roles),
            "iss": self._issuer,
            "aud": self._audience,
            "iat": now,
            "exp": now + ttl_seconds,
        }
        return jwt.encode(claims, self._key, algorithm="HS256")

    def verifier(self) -> JWTVerifier:
        return JWTVerifier(self._key, self._issuer, self._audience)


class RoleDirectory:
    """Current role assignments, consulted again when an approval is executed."""

    def __init__(self, assignments: dict[str, Iterable[str]] | None = None) -> None:
        self._roles = {u: frozenset(r) for u, r in (assignments or {}).items()}

    def set_roles(self, user_id: str, roles: Iterable[str]) -> None:
        self._roles[user_id] = frozenset(roles)

    def roles_of(self, user_id: str) -> frozenset[str]:
        return self._roles.get(user_id, frozenset())
