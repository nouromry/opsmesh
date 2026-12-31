"""What the gateway knows about: its routes, its agents, their scopes and their skills.

Anything not listed here is unknown, and unknown means deny. Agent scopes are derived from the
same McpAccess lists the agents use (agents/identities.py), so the two cannot drift apart.
"""

from __future__ import annotations

import os
from collections.abc import Mapping

from agents.identities import ALL as IDENTITIES

# MCP routes: /mcp/<route> -> upstream server.
MCP_UPSTREAMS = {
    "metrics": ("METRICS_MCP_UPSTREAM", "http://metrics-mcp:8101/mcp"),
    "logs": ("LOGS_MCP_UPSTREAM", "http://logs-mcp:8102/mcp"),
    "k8s-read": ("K8S_MCP_READ_UPSTREAM", "http://k8s-mcp:8103/mcp"),
    "k8s": ("K8S_MCP_UPSTREAM", "http://k8s-mcp:8104/mcp"),
}
SERVER_ROUTE = {"metrics-mcp": "metrics", "logs-mcp": "logs", "k8s-read": "k8s-read", "k8s": "k8s"}

# A2A routes: /a2a/<agent>/ -> upstream agent.
A2A_UPSTREAMS = {
    "incident-commander": ("INCIDENT_COMMANDER_UPSTREAM", "http://incident-commander:8201"),
    "metrics-agent": ("METRICS_AGENT_UPSTREAM", "http://metrics-agent:8202"),
    "logs-agent": ("LOGS_AGENT_UPSTREAM", "http://logs-agent:8203"),
    "remediation-agent": ("REMEDIATION_AGENT_UPSTREAM", "http://remediation-agent:8204"),
}

# Who may send A2A messages to whom. Humans reach only the commander.
A2A_PEERS = {"incident-commander": ("metrics-agent", "logs-agent", "remediation-agent")}
HUMAN_A2A_PEERS = ("incident-commander",)

# The skills each agent may advertise on its Agent Card. A card with anything else is rejected.
SKILLS = {
    "incident-commander": frozenset({"investigate-incident"}),
    "metrics-agent": frozenset({"investigate-metrics"}),
    "logs-agent": frozenset({"investigate-logs"}),
    "remediation-agent": frozenset({"plan-remediation", "request-approval"}),
}

# Every registered human key gets these roles. Phase 5 can split them per person.
HUMAN_ROLES = frozenset({"investigate", "approve", "kill_switch", "repin", "policy", "viewer"})
VIEWER_ROLES = frozenset({"viewer"})   # a dashboard token (kind "viewer"): GET /api/* and nothing else


def upstream(table: Mapping[str, tuple[str, str]], name: str) -> str | None:
    if name not in table:
        return None
    env, default = table[name]
    return (os.getenv(env) or default).rstrip("/")


def scopes_for(agent: str, route_tools: Mapping[str, set[str] | frozenset[str]]) -> list[str]:
    """`route_tools` lists the pinned tools of each MCP route; "every tool" means every pinned one."""
    identity = IDENTITIES.get(agent)
    if identity is None:
        return []
    scopes: set[str] = set()
    for access in identity.mcp:
        route = SERVER_ROUTE[access.server]
        tools = set(route_tools.get(route, set())) if access.tools is None else set(access.tools)
        scopes |= {f"mcp:{route}:{tool}" for tool in tools | set(access.code_tools)}
    scopes |= {f"a2a:{peer}" for peer in A2A_PEERS.get(agent, ())}
    return sorted(scopes)

