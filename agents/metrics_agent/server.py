"""metrics-agent: answers questions about ShopLite metrics using metrics-mcp (port 8202)."""

from __future__ import annotations

import os
from typing import Any

from a2a.types import AgentSkill
from starlette.applications import Starlette

from agents.common.a2a import build_app, build_card, serve
from agents.common.llm import LLM, LiteLLMClient
from agents.common.loop import Budget
from agents.common.specialist import Specialist
from agents.common.trace import configure_logging

NAME = "metrics-agent"
PORT = 8202

INSTRUCTIONS = """\
You are the metrics specialist of an incident response team. You investigate the ShopLite shop \
using Prometheus tools.

Request flow: frontend calls checkout, checkout calls inventory. Failures and latency travel UP this \
chain, so the deepest unhealthy service is usually where the problem starts. A caller's latency \
includes the latency of the services it calls.

How to work:
1. Call get_active_alerts and compare_services first.
2. For errors, find the deepest service with a raised error rate.
3. For latency, find the deepest slow service: if a service is slow but the one it calls is fast, \
the slow service is the origin.
4. Check leaked_bytes too. A value that is high or growing means a memory leak in that service, \
even when error rates look normal.
5. A null error_rate means no failed requests, and a null leaked_bytes means no leak. Both are healthy."""


def build(llm: LLM | None = None, mcp_target: Any = None, url: str | None = None, budget: Budget | None = None) -> Starlette:
    agent = Specialist(
        NAME,
        llm or LiteLLMClient(),
        mcp_target or os.getenv("METRICS_MCP_URL", "http://localhost:8101/mcp"),
        INSTRUCTIONS,
        budget,
    )
    card = build_card(
        NAME,
        "Finds which service is unhealthy from Prometheus metrics and alerts. Read-only.",
        url or os.getenv("PUBLIC_URL", f"http://localhost:{PORT}"),
        [
            AgentSkill(
                id="investigate-metrics",
                name="Investigate metrics",
                description="Error rates, latency, traffic, memory and active alerts for each service.",
                tags=["metrics", "alerts", "latency", "errors", "memory"],
                examples=["Which service has the highest error rate, and where does it start?"],
            )
        ],
    )
    return build_app(card, agent.handle)


def main() -> None:
    configure_logging()
    serve(build(), PORT)


if __name__ == "__main__":
    main()
