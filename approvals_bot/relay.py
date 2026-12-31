"""The bot's only way to the gateway: three /relay endpoints, each call with a fresh 60-second token.

The constants match agents/common/auth.py (tested); they are copied so the bot image needs nothing
from the agents' code.
"""

from __future__ import annotations

import time
import uuid
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import jwt

RELAY_ISSUER = "opsmesh-relay"
AUDIENCE = "opsmesh-gateway"
RELAY_TTL_S = 60


class RelayClient:
    def __init__(self, gateway_url: str, name: str, private_pem: bytes, transport: httpx.BaseTransport | None = None,
                 clock: Callable[[], float] = time.time):
        self.url = gateway_url.rstrip("/")
        self.name = name
        self._key = private_pem
        self.clock = clock   # tests share one fake clock with the gateway
        self.http = httpx.Client(transport=transport, timeout=30)

    @classmethod
    def from_env(cls, env: dict[str, str]) -> RelayClient:
        name = env.get("RELAY_NAME", "approvals-bot")
        key_dir = Path(env.get("RELAY_KEY_DIR", "/run/opsmesh/keys"))
        return cls(env.get("GATEWAY_URL", "http://gateway:8300"), name, (key_dir / f"{name}.pem").read_bytes())

    def token(self) -> str:
        now = int(self.clock())
        return jwt.encode({"iss": RELAY_ISSUER, "sub": self.name, "aud": AUDIENCE, "kind": "relay", "iat": now,
                           "exp": now + RELAY_TTL_S, "jti": uuid.uuid4().hex}, self._key, algorithm="ES256",
                          headers={"kid": self.name, "typ": "JWT"})

    def _call(self, method: str, path: str, body: dict[str, Any] | None = None,
              headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        r = self.http.request(method, self.url + path, json=body,
                              headers={"authorization": f"Bearer {self.token()}"} | (headers or {}))
        try:
            data = r.json()
        except ValueError:
            data = {"error": r.text[:300]}
        return r.status_code, data if isinstance(data, dict) else {"error": "unexpected answer"}

    def approvals(self) -> list[dict[str, Any]]:
        status, data = self._call("GET", "/relay/approvals")
        if status != 200:
            raise RuntimeError(f"the gateway refused to list approvals ({status}): {data.get('error')}")
        return data.get("approvals", [])

    def posted(self, approval_id: str, channel: str, ts: str, shown_status: str) -> tuple[int, dict[str, Any]]:
        return self._call("POST", f"/relay/approvals/{approval_id}/message",
                          {"channel": channel, "ts": ts, "shown_status": shown_status})

    def decide(self, approval_id: str, verb: str, user_id: str, display_name: str | None, review_hash: str,
               confirm_text: str | None = None, reason: str | None = None,
               headers: dict[str, str] | None = None) -> tuple[int, dict[str, Any]]:
        body = {"verb": verb, "slack_user_id": user_id, "display_name": display_name, "review_hash": review_hash}
        if confirm_text is not None:
            body["confirm_text"] = confirm_text
        if reason:
            body["reason"] = reason
        return self._call("POST", f"/relay/approvals/{approval_id}/decision", body, headers)
