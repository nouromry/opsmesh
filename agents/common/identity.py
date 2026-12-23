"""Who an agent is and what it may reach. The gateway builds each agent's token scopes from the
same McpAccess lists (gateway/registry.py), so what an agent asks for and what it is allowed agree."""

from __future__ import annotations

import os
from dataclasses import dataclass

from agents.common.auth import AuthHook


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
    auth: AuthHook | None = None  # one instance per agent, holding that agent's own key

    def __post_init__(self) -> None:
        if self.auth is None:
            object.__setattr__(self, "auth", AuthHook(self.name))

    def public_url(self) -> str:
        own = f"{self.name.upper().replace('-', '_')}_PUBLIC_URL"  # e.g. METRICS_AGENT_PUBLIC_URL
        return os.getenv(own) or os.getenv("PUBLIC_URL") or f"http://localhost:{self.port}"
