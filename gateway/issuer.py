"""The token issuer: trades an agent's signed client assertion for a short-lived access token.

POST /token (RFC 6749 client_credentials with an RFC 7523 private_key_jwt client assertion):

    grant_type=client_credentials
    client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer
    client_assertion=<JWT signed with the agent's own key: iss=sub=agent, aud=opsmesh-issuer, <=60 s, jti>

The answer is an ES256 access token: iss opsmesh-issuer, sub = agent, aud opsmesh-gateway,
exp <= 10 minutes, kind "agent", scope = what the registry allows that agent. The request cannot
ask for scopes. Each assertion works once. Human tokens are never issued here.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from urllib.parse import parse_qs

import jwt
from starlette.requests import Request
from starlette.responses import JSONResponse

from agents.common.auth import (
    ACCESS_TTL_S,
    ALG,
    ASSERTION_AUDIENCE,
    ASSERTION_TTL_S,
    AUDIENCE,
    CLIENT_ASSERTION_TYPE,
    ISSUER,
    MAX_ACCESS_TTL_S,
)
from gateway.tokens import AuthError, check_times, decode

ISSUER_KID = "opsmesh-issuer-1"


class Issuer:
    def __init__(self, private_pem: bytes, agent_keys: dict[str, bytes], scopes: Callable[[str], list[str]],
                 ttl_s: int = ACCESS_TTL_S, clock=time.time):
        if not 0 < ttl_s <= MAX_ACCESS_TTL_S:
            raise ValueError(f"access tokens live at most {MAX_ACCESS_TTL_S}s")
        self._key = private_pem
        self.agent_keys = agent_keys
        self.scopes = scopes
        self.ttl_s = ttl_s
        self.clock = clock
        self._seen: dict[str, float] = {}  # assertion jti -> when it can be forgotten

    def mint(self, agent: str) -> str:
        now = int(self.clock())
        claims = {"iss": ISSUER, "sub": agent, "aud": AUDIENCE, "kind": "agent", "iat": now,
                  "exp": now + self.ttl_s, "jti": uuid.uuid4().hex, "scope": " ".join(self.scopes(agent))}
        return jwt.encode(claims, self._key, algorithm=ALG, headers={"kid": ISSUER_KID, "typ": "at+jwt"})

    def exchange(self, assertion: str) -> tuple[str, dict]:
        """Returns (agent, token response). Raises AuthError."""
        try:
            agent = jwt.get_unverified_header(assertion).get("kid", "")
        except jwt.PyJWTError as e:
            raise AuthError("client assertion is malformed") from e
        key = self.agent_keys.get(agent)
        if key is None:
            raise AuthError("unknown agent")
        claims = decode(assertion, key, agent, ASSERTION_AUDIENCE)
        now = self.clock()
        check_times(claims, now, ASSERTION_TTL_S)
        if claims["sub"] != agent:
            raise AuthError("client assertion subject does not match its key")
        self._seen = {j: t for j, t in self._seen.items() if t > now}
        if claims["jti"] in self._seen:
            raise AuthError("client assertion was already used")
        self._seen[claims["jti"]] = claims["exp"] + 60
        token = self.mint(agent)
        return agent, {"access_token": token, "token_type": "Bearer", "expires_in": self.ttl_s,
                       "scope": " ".join(self.scopes(agent))}

    async def handle(self, request: Request) -> tuple[str | None, JSONResponse]:
        """The /token endpoint. Returns (agent or None, response) so the caller can log the decision."""
        # Parsed here rather than with request.form(), which needs python-multipart: the gateway image
        # does not have it, and a token request is small, urlencoded and nothing else (RFC 6749).
        if request.headers.get("content-type", "").split(";")[0].strip() != "application/x-www-form-urlencoded":
            return None, JSONResponse({"error": "invalid_request"}, status_code=400)
        raw = await request.body()
        if len(raw) > 8192:
            return None, JSONResponse({"error": "invalid_request"}, status_code=413)
        pairs = parse_qs(raw.decode("utf-8", "replace"), strict_parsing=False)
        if any(len(v) > 1 for v in pairs.values()):  # a repeated field is ambiguous (RFC 6749 3.2)
            return None, JSONResponse({"error": "invalid_request"}, status_code=400)
        form = {k: v[0] for k, v in pairs.items()}
        if form.get("grant_type") != "client_credentials" or form.get("client_assertion_type") != CLIENT_ASSERTION_TYPE:
            return None, JSONResponse({"error": "unsupported_grant_type"}, status_code=400)
        try:
            agent, body = self.exchange(str(form.get("client_assertion", "")))
        except AuthError as e:
            return None, JSONResponse({"error": "invalid_client", "error_description": str(e)}, status_code=401)
        return agent, JSONResponse(body, headers={"Cache-Control": "no-store"})
