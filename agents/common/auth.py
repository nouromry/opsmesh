"""Credentials for the OpsMesh gateway (Phase 4), seen from the caller's side.

Two kinds of principal, with separate keys and separate token types:

- Agents. Each agent has its own ES256 key pair. It signs a 60-second client assertion
  (RFC 7523 private_key_jwt) and trades it at the gateway's issuer for an access token
  (iss opsmesh-issuer, sub = agent name, aud opsmesh-gateway, at most 10 minutes). The scopes in
  that token come from the gateway's registry, never from the request.
- Humans. A human signs a short token with a key that only exists on their machine
  (iss opsmesh-human). The issuer never mints this kind, so an agent cannot get one, and approval
  endpoints accept nothing else.

Without GATEWAY_URL an agent sends no credential (unit tests, direct local runs); the gateway
denies such calls.
"""

from __future__ import annotations

import asyncio
import os
import time
import uuid
from pathlib import Path
from typing import Any

import httpx
import httpx2
import jwt

ALG = "ES256"
ISSUER = "opsmesh-issuer"  # mints agent access tokens (gateway/issuer.py)
ASSERTION_AUDIENCE = "opsmesh-issuer"  # an agent's client assertion is only good at the token endpoint
AUDIENCE = "opsmesh-gateway"  # every access token, agent or human
HUMAN_ISSUER = "opsmesh-human"  # humans sign their own tokens; the issuer cannot
ASSERTION_TTL_S = 60
ACCESS_TTL_S = 300
MAX_ACCESS_TTL_S = 600
HUMAN_TTL_S = 300
VIEWER_TTL_S = 8 * 3600   # the dashboard's read-only token (scripts/dashboard.py): reads /api/*, nothing else
RELAY_ISSUER = "opsmesh-relay"  # the Slack approvals bot (approvals_bot/): forwards decisions, nothing else
RELAY_TTL_S = 60
CLIENT_ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"

INCIDENT_HEADER = "X-OpsMesh-Incident"
INCIDENT_META = "opsmesh/incident_id"  # the same id inside MCP _meta and A2A message metadata
DEFAULT_KEY_DIR = "/run/opsmesh/keys"


class CredentialError(RuntimeError):
    pass


def sign(private_pem: bytes, kid: str, claims: dict[str, Any]) -> str:
    return jwt.encode(claims, private_pem, algorithm=ALG, headers={"kid": kid, "typ": "JWT"})


def client_assertion(agent: str, private_pem: bytes, now: float | None = None) -> str:
    now = int(time.time() if now is None else now)
    return sign(private_pem, agent, {"iss": agent, "sub": agent, "aud": ASSERTION_AUDIENCE, "iat": now,
                                     "exp": now + ASSERTION_TTL_S, "jti": uuid.uuid4().hex})


def human_token(name: str, private_pem: bytes, ttl_s: int = HUMAN_TTL_S, now: float | None = None) -> str:
    now = int(time.time() if now is None else now)
    return sign(private_pem, name, {"iss": HUMAN_ISSUER, "sub": name, "aud": AUDIENCE, "kind": "human",
                                    "iat": now, "exp": now + ttl_s, "jti": uuid.uuid4().hex})


def viewer_token(name: str, private_pem: bytes, ttl_s: int = VIEWER_TTL_S, now: float | None = None) -> str:
    """Signed with the human's own key, but kind "viewer": the gateway gives it the viewer role only."""
    now = int(time.time() if now is None else now)
    return sign(private_pem, name, {"iss": HUMAN_ISSUER, "sub": name, "aud": AUDIENCE, "kind": "viewer",
                                    "iat": now, "exp": now + min(ttl_s, VIEWER_TTL_S), "jti": uuid.uuid4().hex})


def read_key(path: Path) -> bytes:
    try:
        return path.read_bytes()
    except OSError as e:
        raise CredentialError(f"no key at {path}; run scripts/keys.py (cluster_up.sh does it for you)") from e


class TokenSource:
    """Fetches this agent's access token from the issuer and reuses it until a minute before it expires."""

    def __init__(self, agent: str, private_pem: bytes, token_url: str,
                 transport: httpx.AsyncBaseTransport | None = None, clock=time.time):
        self.agent = agent
        self._key = private_pem
        self.token_url = token_url
        self._transport = transport
        self._clock = clock
        self._token: str | None = None
        self._expires_at = 0.0
        self._lock = asyncio.Lock()

    async def token(self) -> str:
        async with self._lock:
            if self._token is None or self._clock() > self._expires_at - 60:
                await self._refresh()
            return self._token  # type: ignore[return-value]

    async def _refresh(self) -> None:
        form = {"grant_type": "client_credentials", "client_assertion_type": CLIENT_ASSERTION_TYPE,
                "client_assertion": client_assertion(self.agent, self._key, self._clock())}
        async with httpx.AsyncClient(transport=self._transport, timeout=10) as http:
            r = await http.post(self.token_url, data=form)
        if r.status_code != 200:
            raise CredentialError(f"the gateway refused a token for {self.agent}: {r.status_code} {r.text[:200]}")
        body = r.json()
        self._token = body["access_token"]
        self._expires_at = self._clock() + int(body["expires_in"])


class AuthHook:
    """The single place where an agent's identity plugs in (one instance per agent).

    Not governed (no GATEWAY_URL, or no agent name): calls carry only the incident id. Governed:
    every A2A and MCP call also carries the agent's access token, and its Agent Card is signed
    with the agent's key so the gateway can tell it from an impostor.
    """

    def __init__(self, name: str | None = None, key_dir: str | Path | None = None, gateway_url: str | None = None,
                 transport: httpx.AsyncBaseTransport | None = None, clock=time.time):
        self.name = name
        self._key_dir = key_dir
        self._gateway_url = gateway_url
        self._transport = transport
        self._clock = clock
        self._source: TokenSource | None = None

    @property
    def gateway_url(self) -> str | None:
        return (self._gateway_url or os.getenv("GATEWAY_URL") or "").rstrip("/") or None

    @property
    def governed(self) -> bool:
        return bool(self.name and self.gateway_url)

    def private_key(self) -> bytes:
        key_dir = Path(self._key_dir or os.getenv("OPSMESH_KEY_DIR") or DEFAULT_KEY_DIR)
        return read_key(key_dir / f"{self.name}.pem")

    async def headers(self, incident_id: str | None = None) -> dict[str, str]:
        headers = {INCIDENT_HEADER: incident_id} if incident_id else {}
        if self.governed:
            if self._source is None:
                self._source = TokenSource(self.name, self.private_key(), f"{self.gateway_url}/token", self._transport,
                                           self._clock)
            headers["Authorization"] = f"Bearer {await self._source.token()}"
        return headers

    def mcp_auth(self, incident_id: str | None = None) -> httpx2.Auth | None:
        """For mcp.Client(url, auth=...). None when there is nothing to add."""
        return _McpAuth(self, incident_id) if (self.governed or incident_id) else None

    def sign_card(self, card: Any) -> Any:
        """Sign the Agent Card (JWS over its canonical JSON, a2a-sdk signing) when governed."""
        if not self.governed:
            return card
        from a2a.utils.signing import create_agent_card_signer

        return create_agent_card_signer(self.private_key(), {"kid": self.name, "alg": ALG, "typ": "JOSE"})(card)

    def outgoing(self) -> list[Any]:
        """A2A client interceptors. Credentials travel as per-call headers (see headers())."""
        return []

    def incoming(self) -> Any:
        """Builds the server-side call context. Agents accept traffic only from the gateway
        (NetworkPolicy), which has already checked the caller."""
        from a2a.server.routes import DefaultServerCallContextBuilder

        return DefaultServerCallContextBuilder()


class _McpAuth(httpx2.Auth):
    def __init__(self, hook: AuthHook, incident_id: str | None):
        self.hook = hook
        self.incident_id = incident_id

    async def async_auth_flow(self, request):  # type: ignore[override]
        for key, value in (await self.hook.headers(self.incident_id)).items():
            request.headers[key] = value
        yield request


class HumanAuth(AuthHook):
    """A person's credential, for scripts/investigate.py and scripts/approve.py: every call gets a fresh
    short token signed with the person's own key (.keys/humans/<name>.pem). Never given to an agent."""

    def __init__(self, name: str, private_pem: bytes, clock=time.time):
        super().__init__(None, clock=clock)
        self.human = name
        self._pem = private_pem

    @classmethod
    def from_keys(cls, name: str | None = None, keys_dir: str | Path | None = None, clock=time.time) -> HumanAuth:
        name = name or os.getenv("OPSMESH_HUMAN") or "operator"
        root = Path(keys_dir or os.getenv("OPSMESH_KEYS") or Path(__file__).resolve().parents[2] / ".keys")
        return cls(name, read_key(root / "humans" / f"{name}.pem"), clock)

    def bearer(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {human_token(self.human, self._pem, now=self._clock())}"}

    def viewer(self, ttl_s: int = VIEWER_TTL_S) -> str:
        """A read-only dashboard token (scripts/dashboard.py)."""
        return viewer_token(self.human, self._pem, ttl_s, now=self._clock())

    async def headers(self, incident_id: str | None = None) -> dict[str, str]:
        return self.bearer() | ({INCIDENT_HEADER: incident_id} if incident_id else {})

    def mcp_auth(self, incident_id: str | None = None) -> None:
        return None  # people do not call tools

    def sign_card(self, card: Any) -> Any:
        return card
