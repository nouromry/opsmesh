"""Who an agent is and what it may reach. Splitting agents into separate pods, or giving each its
own credentials in Phase 4, changes values here, not code."""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from agents.common.a2a import AuthHook


@dataclass(frozen=True)
class McpAccess:
    """One MCP endpoint an agent may use."""

    server: str
    url_env: str
    default_url: str | None  # None: off unless url_env is set (k8s endpoints in docker-compose lite mode)
    tools: frozenset[str] | None = None  # offered to the LLM; None means every tool the server lists
    code_tools: frozenset[str] = frozenset()  # callable by the agent's code only, never offered to the LLM

    def url(self) -> str | None:
        value = os.getenv(self.url_env, "") or self.default_url
        return None if not value or value == "off" else value


@dataclass(frozen=True)
class AgentIdentity:
    name: str
    port: int
    mcp: tuple[McpAccess, ...] = ()
    auth: AuthHook = field(default_factory=AuthHook)  # one instance per agent, replaced in Phase 4

    def public_url(self) -> str:
        own = f"{self.name.upper().replace('-', '_')}_PUBLIC_URL"  # e.g. METRICS_AGENT_PUBLIC_URL
        return os.getenv(own) or os.getenv("PUBLIC_URL") or f"http://localhost:{self.port}"
