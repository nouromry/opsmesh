"""metrics-agent: answers questions about ShopLite metrics using metrics-mcp (port 8202)."""

from __future__ import annotations

from typing import Any

from a2a.types import AgentSkill
from starlette.applications import Starlette

from agents.common.a2a import build_app, build_card, serve
from agents.common.llm import LLM, LiteLLMClient
from agents.common.loop import Budget
from agents.common.identity import AgentIdentity
from agents.common.specialist import Specialist, resolve
from agents.common import telemetry
from agents.common.trace import configure_logging
from agents.identities import METRICS

NAME = METRICS.name
PORT = METRICS.port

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
5. A null error_rate means no failed requests, and a null leaked_bytes means no leak. Both are healthy.

If Kubernetes tools are available (list_pods, get_events, describe_deployment, get_deploy_history):
- Call list_pods and get_deploy_history early. A rollout shortly before the problem began points to \
that release; report its version, revision and how many minutes ago it rolled out.
- OOMKilled as last termination reason means the container ran out of memory.
- CrashLoopBackOff means a container fails right at start-up, often after a config change.
- A pod that was deleted and replaced, with healthy metrics now, has healed by itself: say so."""


def build(llm: LLM | None = None, mcp: dict[str, Any] | None = None, url: str | None = None,
          budget: Budget | None = None, identity: AgentIdentity = METRICS) -> Starlette:
    """`mcp` maps endpoint names to in-process servers (tests); otherwise URLs come from the identity."""
    agent = Specialist(
        identity.name,
        llm or LiteLLMClient(),
        resolve(identity.mcp, mcp),
        INSTRUCTIONS,
        budget,
        identity.auth,
    )
    card = build_card(
        identity.name,
        "Finds which service is unhealthy from Prometheus metrics, alerts and Kubernetes state. Read-only.",
        url or identity.public_url(),
        [
            AgentSkill(
                id="investigate-metrics",
                name="Investigate metrics",
                description="Error rates, latency, traffic, memory and active alerts for each service.",
                tags=["metrics", "alerts", "latency", "errors", "memory", "kubernetes", "rollouts"],
                examples=["Which service has the highest error rate, and where does it start?"],
            )
        ],
    )
    return build_app(card, agent.handle, auth=identity.auth)


def main() -> None:
    configure_logging()
    telemetry.setup("metrics-agent")
    serve(build(), PORT)


if __name__ == "__main__":
    main()
