"""Signed, short-lived confirm tokens for two-step writes.

A write tool first runs as a server-side dry-run and returns a token. Applying the change means
calling the same tool again with that token. The token is an explicit handle instead of session
state (the MCP 2026-07-28 core is stateless), and it is where the Phase 4 gateway will demand a
human approval before letting the second call through.

The token binds the tool, its exact arguments, an expiry and the deployment's resourceVersion.
Once the change is applied the resourceVersion moves on, so a token works at most once, and a
token for a deployment that changed since its dry-run is refused: what was reviewed is what runs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from collections.abc import Callable
from typing import Any

TTL_S = 600  # a pending approval can never outlive its token, and people need time to review


class TokenError(ValueError):
    pass


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def args_digest(args: dict[str, Any]) -> str:
    canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


class ConfirmSigner:
    def __init__(self, key: bytes, ttl_s: int = TTL_S, clock: Callable[[], float] = time.time):
        if len(key) < 32:
            raise ValueError("the confirm key must be at least 32 bytes")
        self._key = key
        self.ttl_s = ttl_s
        self.clock = clock

    def _sign(self, body: bytes) -> str:
        return _b64(hmac.new(self._key, body, hashlib.sha256).digest())

    def issue(self, tool: str, args: dict[str, Any], resource_version: str) -> tuple[str, dict[str, Any]]:
        now = int(self.clock())
        payload = {"v": 1, "tool": tool, "args": args_digest(args), "rv": resource_version,
                   "iat": now, "exp": now + self.ttl_s}
        body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
        return f"{_b64(body)}.{self._sign(body)}", payload

    def verify(self, token: str, tool: str, args: dict[str, Any], resource_version: str) -> dict[str, Any]:
        """Return the payload, or raise TokenError with a reason that is safe to show."""
        try:
            body_b64, signature = token.split(".")
            body = _unb64(body_b64)
        except (ValueError, TypeError) as e:
            raise TokenError("confirm_token is malformed") from e
        if not hmac.compare_digest(signature, self._sign(body)):
            raise TokenError("confirm_token signature is invalid")
        payload = json.loads(body)
        if payload.get("exp", 0) < self.clock():
            raise TokenError("confirm_token has expired; run the dry-run again")
        if payload.get("tool") != tool or payload.get("args") != args_digest(args):
            raise TokenError("confirm_token was issued for a different tool or different arguments")
        if payload.get("rv") != resource_version:
            raise TokenError("the deployment changed since the dry-run (or this token was already used); run the dry-run again")
        return payload
