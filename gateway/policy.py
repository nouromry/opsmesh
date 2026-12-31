"""Asks OPA for a decision. OPA unreachable or answering nonsense means deny (fail closed).

POST {OPA_URL}/v1/data/opsmesh/gateway/decision  {"input": {...}}
  -> {"result": {"decision": "allow|deny|require_approval", "reasons": [...], "risk": "low|medium|high"}}
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol

import httpx

DECISIONS = ("allow", "deny", "require_approval")
RISKS = ("low", "medium", "high")
DECISION_PATH = "/v1/data/opsmesh/gateway/decision"


@dataclass
class Decision:
    decision: str
    reasons: list[str] = field(default_factory=list)
    risk: str = "low"
    error: bool = False  # the policy engine failed; this is the fail-closed answer

    @classmethod
    def deny(cls, *reasons: str, risk: str = "low", error: bool = False) -> Decision:
        return cls("deny", list(reasons), risk, error)


class Policy(Protocol):
    async def decide(self, input: dict[str, Any]) -> Decision: ...

    async def set_data(self, path: str, value: Any) -> bool: ...


class OpaPolicy:
    def __init__(self, url: str, transport: httpx.AsyncBaseTransport | None = None, timeout_s: float = 2.0):
        self.base = url.rstrip("/")
        self.url = self.base + DECISION_PATH
        self.http = httpx.AsyncClient(transport=transport, timeout=timeout_s)

    async def decide(self, input: dict[str, Any]) -> Decision:
        try:
            r = await self.http.post(self.url, json={"input": input})
            r.raise_for_status()
            result = r.json().get("result")
        except (httpx.HTTPError, ValueError) as e:
            return Decision.deny(f"policy engine unavailable ({type(e).__name__}); failing closed", risk="high", error=True)
        return parse(result)

    async def set_data(self, path: str, value: Any) -> bool:
        """Runtime policy data (PUT /v1/data/<path>): settings a human changed. False if OPA refused."""
        try:
            r = await self.http.put(f"{self.base}/v1/data/{path}", json=value)
            return r.status_code == 204
        except httpx.HTTPError:
            return False

    async def aclose(self) -> None:
        await self.http.aclose()


def parse(result: Any) -> Decision:
    if not isinstance(result, dict) or result.get("decision") not in DECISIONS:
        return Decision.deny("policy returned no valid decision; failing closed", risk="high", error=True)
    reasons = result.get("reasons") or []
    if not isinstance(reasons, list):
        reasons = [str(reasons)]
    risk = result.get("risk") if result.get("risk") in RISKS else "high"
    return Decision(result["decision"], sorted(str(r) for r in reasons), risk)
