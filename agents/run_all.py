"""Run several agents in one process, to save memory on a small cluster (LiteLLM alone is ~200 MB).

Each agent still has its own A2A server, port, Agent Card and identity (agents/identities.py), so
running them as separate pods later is a deployment change only:
    AGENTS=metrics-agent python -m agents.run_all
"""

from __future__ import annotations

import asyncio
import os

import uvicorn

from agents.commander import server as commander
from agents.common import telemetry
from agents.common.trace import configure_logging
from agents.identities import ALL
from agents.logs_agent import server as logs_agent
from agents.metrics_agent import server as metrics_agent
from agents.remediation_agent import server as remediation_agent

BUILDERS = {
    "incident-commander": commander.build,
    "metrics-agent": metrics_agent.build,
    "logs-agent": logs_agent.build,
    "remediation-agent": remediation_agent.build,
}


def main() -> None:
    configure_logging()
    telemetry.setup("opsmesh-agents")
    names = [n.strip() for n in os.getenv("AGENTS", ",".join(BUILDERS)).split(",") if n.strip()]
    unknown = set(names) - set(BUILDERS)
    if unknown:
        raise SystemExit(f"unknown agents: {', '.join(sorted(unknown))}; known: {', '.join(BUILDERS)}")
    host = os.getenv("HOST", "0.0.0.0")
    servers = [
        uvicorn.Server(uvicorn.Config(BUILDERS[n](identity=ALL[n]), host=host, port=ALL[n].port, log_level="warning"))
        for n in names
    ]

    async def serve() -> None:
        await asyncio.gather(*(s.serve() for s in servers))

    asyncio.run(serve())


if __name__ == "__main__":
    main()
