"""The four OpsMesh agents. Each has its own name, port, AuthHook and MCP access list."""

from __future__ import annotations

from agents.common.identity import AgentIdentity, McpAccess

K8S_WRITE_TOOLS = frozenset({"restart_deployment", "rollback_deployment", "scale_deployment", "patch_resources"})

COMMANDER = AgentIdentity("incident-commander", 8201)  # no MCP access at all

METRICS = AgentIdentity("metrics-agent", 8202, mcp=(
    McpAccess("metrics-mcp", "METRICS_MCP_URL", "http://localhost:8101/mcp"),
    McpAccess("k8s-read", "K8S_MCP_READ_URL", None,
              tools=frozenset({"list_pods", "get_events", "describe_deployment", "get_deploy_history"})),
))

LOGS = AgentIdentity("logs-agent", 8203, mcp=(
    McpAccess("logs-mcp", "LOGS_MCP_URL", "http://localhost:8102/mcp"),
    McpAccess("k8s-read", "K8S_MCP_READ_URL", None, tools=frozenset({"get_pod_logs"})),
))

# The LLM may only look; the write tools are called by the agent's code, as dry-runs, after checks.
REMEDIATION = AgentIdentity("remediation-agent", 8204, mcp=(
    McpAccess("k8s", "K8S_MCP_URL", None,
              tools=frozenset({"list_pods", "describe_deployment", "get_rollout_history", "get_events"}),
              code_tools=K8S_WRITE_TOOLS),
))

ALL = {a.name: a for a in (COMMANDER, METRICS, LOGS, REMEDIATION)}
