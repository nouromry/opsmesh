"""Who is calling: validates agent access tokens and human tokens.

Each issuer has its own keys, chosen by the token's `iss`, and only ES256 is accepted, so a token
can't switch algorithms or claim another issuer's key. Agent tokens must be signed by the
gateway's issuer; human tokens by a registered human key. An agent never holds either key.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field

import jwt

from agents.common.auth import (
    ALG,
    AUDIENCE,
    HUMAN_ISSUER,
    HUMAN_TTL_S,
    ISSUER,
    MAX_ACCESS_TTL_S,
    RELAY_ISSUER,
    RELAY_TTL_S,
    VIEWER_TTL_S,
)
from gateway.registry import HUMAN_ROLES, VIEWER_ROLES

LEEWAY_S = 10
REQUIRED = ["iss", "sub", "aud", "iat", "exp", "jti"]


class AuthError(Exception):
    """The request is not authenticated. The message is safe to return and to log."""


@dataclass(frozen=True)
class Principal:
    kind: str  # "agent" | "human" | "relay" | "gateway"
    name: str
    scopes: frozenset[str] = field(default_factory=frozenset)
    roles: frozenset[str] = field(default_factory=frozenset)
    token_id: str = ""

    def has_scope(self, scope: str) -> bool:
        return self.kind == "agent" and scope in self.scopes

    def has_role(self, role: str) -> bool:
        return self.kind == "human" and role in self.roles


GATEWAY = Principal("gateway", "gateway")


def check_times(claims: dict, now: float, max_ttl_s: int) -> None:
    iat, exp = claims.get("iat"), claims.get("exp")
    if not isinstance(iat, int) or not isinstance(exp, int):
        raise AuthError("token times are missing")
    if exp <= now - LEEWAY_S:
        raise AuthError("token has expired")
    if iat > now + LEEWAY_S:
        raise AuthError("token was issued in the future")
    if exp - iat > max_ttl_s:
        raise AuthError(f"token lifetime is longer than {max_ttl_s}s")


def decode(token: str, key: bytes, issuer: str, audience: str) -> dict:
    """Signature, issuer and audience. Times are checked by check_times, against our clock."""
    try:
        return jwt.decode(token, key, algorithms=[ALG], issuer=issuer, audience=audience,
                          options={"require": REQUIRED, "verify_exp": False, "verify_iat": False, "verify_nbf": False})
    except jwt.InvalidAudienceError as e:
        raise AuthError("token is for another audience") from e
    except jwt.InvalidIssuerError as e:
        raise AuthError("token has the wrong issuer") from e
    except jwt.MissingRequiredClaimError as e:
        raise AuthError(f"token is missing the {e.claim} claim") from e
    except jwt.PyJWTError as e:
        raise AuthError("token signature is invalid") from e


class Authenticator:
    def __init__(self, issuer_public: bytes, humans: dict[str, bytes], agents: frozenset[str], clock=time.time,
                 relays: dict[str, bytes] | None = None):
        self.issuer_public = issuer_public
        self.humans = humans
        self.agents = agents
        self.clock = clock
        self.relays = relays or {}

    def authenticate(self, authorization: str | None) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise AuthError("no bearer token")
        token = authorization.removeprefix("Bearer ").strip()
        try:
            unverified = jwt.decode(token, options={"verify_signature": False})
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as e:
            raise AuthError("token is malformed") from e
        issuer = unverified.get("iss")
        if issuer == ISSUER:
            return self._agent(token)
        if issuer == HUMAN_ISSUER:
            return self._human(token, str(header.get("kid", "")))
        if issuer == RELAY_ISSUER:
            return self._relay(token, str(header.get("kid", "")))
        raise AuthError("token has the wrong issuer")

    def _agent(self, token: str) -> Principal:
        claims = decode(token, self.issuer_public, ISSUER, AUDIENCE)
        check_times(claims, self.clock(), MAX_ACCESS_TTL_S)
        if claims.get("kind") != "agent":
            raise AuthError("not an agent token")
        if claims["sub"] not in self.agents:
            raise AuthError("token is for an unknown agent")
        scopes = claims.get("scope", "")
        if not isinstance(scopes, str):
            raise AuthError("token scope is malformed")
        return Principal("agent", claims["sub"], frozenset(scopes.split()), token_id=claims["jti"])

    def _human(self, token: str, kid: str) -> Principal:
        key = self.humans.get(kid)
        if key is None:
            raise AuthError("token is signed by an unknown human key")
        claims = decode(token, key, HUMAN_ISSUER, AUDIENCE)
        if claims["sub"] != kid:
            raise AuthError("not a human token")
        if claims.get("kind") == "viewer":   # the dashboard: read-only, up to 8 hours
            check_times(claims, self.clock(), VIEWER_TTL_S)
            return Principal("human", kid, roles=VIEWER_ROLES, token_id=claims["jti"])
        check_times(claims, self.clock(), HUMAN_TTL_S)
        if claims.get("kind") != "human":
            raise AuthError("not a human token")
        return Principal("human", kid, roles=HUMAN_ROLES, token_id=claims["jti"])

    def _relay(self, token: str, kid: str) -> Principal:
        """The approvals bot: no scopes, no roles. Only the /relay/ endpoints accept it."""
        key = self.relays.get(kid)
        if key is None:
            raise AuthError("token is signed by an unknown relay key")
        claims = decode(token, key, RELAY_ISSUER, AUDIENCE)
        check_times(claims, self.clock(), RELAY_TTL_S)
        if claims.get("kind") != "relay" or claims["sub"] != kid:
            raise AuthError("not a relay token")
        return Principal("relay", kid, token_id=claims["jti"])
