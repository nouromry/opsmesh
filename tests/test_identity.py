"""Per-agent identity: which MCP endpoints and tools each agent may use."""

from __future__ import annotations

import httpx
import pytest

from agents.common.a2a import call_agent, discover
from agents.common.llm import FakeLLM, say, use_tools
from agents.common.loop import Budget
from agents.common.schema import SpecialistReport
from agents.identities import ALL, COMMANDER, K8S_WRITE_TOOLS, LOGS, METRICS, REMEDIATION
from agents.logs_agent import server as logs_agent
from agents.metrics_agent import server as metrics_agent
from mcp_servers.k8s.confirm import ConfirmSigner
from mcp_servers.k8s.server import build_server as build_k8s
from mcp_servers.logs.server import build_server as build_logs
from mcp_servers.metrics.server import build_server as build_metrics
from tests.fake_kube import NOW, FakeKube, bad_deploy
from tests.test_mcp_servers import FakeLoki, FakeProm

pytestmark = pytest.mark.anyio
URL = "http://metrics-agent:8202"
REQUEST = {"incident_id": "inc-1", "question": "what is wrong?", "window_minutes": 5}


def k8s(read_only=True, kube=None):
    signer = None if read_only else ConfirmSigner(b"k" * 32)
    return build_k8s(kube or FakeKube.shop(), signer, read_only=read_only, clock=lambda: NOW)


async def ask(app):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as http:
        reply = await call_agent(http, await discover(http, URL), REQUEST, 10)
    return SpecialistReport.model_validate(reply.data)


def test_every_agent_has_its_own_identity():
    assert set(ALL) == {"incident-commander", "metrics-agent", "logs-agent", "remediation-agent"}
    assert len({a.port for a in ALL.values()}) == 4
    assert len({id(a.auth) for a in ALL.values()}) == 4  # separate AuthHook instances for Phase 4
    assert COMMANDER.mcp == ()  # the commander reaches no MCP server
    for agent in (METRICS, LOGS):
        for access in agent.mcp:
            assert not access.code_tools and not (access.tools or set()) & K8S_WRITE_TOOLS
    (k8s_access,) = REMEDIATION.mcp
    assert k8s_access.code_tools == K8S_WRITE_TOOLS and not k8s_access.tools & K8S_WRITE_TOOLS


def test_k8s_endpoints_are_off_unless_configured(monkeypatch):
    monkeypatch.delenv("K8S_MCP_READ_URL", raising=False)
    assert [a.server for a in METRICS.mcp if a.url()] == ["metrics-mcp"]  # docker-compose lite mode
    monkeypatch.setenv("K8S_MCP_READ_URL", "http://k8s-mcp:8103/mcp")
    assert [a.server for a in METRICS.mcp if a.url()] == ["metrics-mcp", "k8s-read"]


def test_public_url_per_agent(monkeypatch):
    monkeypatch.setenv("PUBLIC_URL", "http://shared:1")
    monkeypatch.setenv("REMEDIATION_AGENT_PUBLIC_URL", "http://remediation-agent.opsmesh:8204")
    assert REMEDIATION.public_url() == "http://remediation-agent.opsmesh:8204"
    assert METRICS.public_url() == "http://shared:1"


async def test_metrics_agent_sees_only_its_allowed_tools():
    llm = FakeLLM([use_tools(("get_deploy_history", {"minutes": 60})), say({"summary": "s", "findings": []})])
    # Even pointed at the FULL k8s endpoint, the write tools are filtered out.
    app = metrics_agent.build(llm, {"metrics-mcp": build_metrics(FakeProm()), "k8s-read": k8s(read_only=False)}, URL, Budget())
    report = await ask(app)
    offered = {t["function"]["name"] for t in llm.requests[0]["tools"]}
    assert offered == {"list_services", "get_active_alerts", "get_service_health", "compare_services", "query_promql",
                       "list_pods", "get_events", "describe_deployment", "get_deploy_history"}
    assert [(t.name, t.ok) for t in report.trace] == [("get_deploy_history", True)]


async def test_hijacked_specialist_cannot_call_write_tools():
    kube = FakeKube.shop()
    llm = FakeLLM([
        use_tools(("scale_deployment", {"name": "inventory", "replicas": 0}),
                  ("rollback_deployment", {"name": "inventory"})),
        say({"summary": "s", "findings": []}),
    ])
    app = metrics_agent.build(llm, {"metrics-mcp": build_metrics(FakeProm()), "k8s-read": k8s(False, kube)}, URL, Budget())
    report = await ask(app)
    assert [r.error for r in report.trace] == ["unknown_tool", "unknown_tool"]
    assert not [c for c in kube.calls if c[0] == "patch_deployment"]  # not even a dry-run


async def test_logs_agent_reads_previous_pod_logs():
    kube = FakeKube.shop()
    kube.logs[("checkout", True)] = "config error: DOWNSTREAM_TIMEOUT_S='3s' is not a number of seconds"
    llm = FakeLLM([
        use_tools(("get_pod_logs", {"service": "checkout", "previous": True})),
        say({"summary": "checkout crashes at start", "suspected_service": "checkout",
             "findings": [{"tool": "get_pod_logs", "service": "checkout", "finding": "invalid DOWNSTREAM_TIMEOUT_S"}]}),
    ])
    app = logs_agent.build(llm, {"logs-mcp": build_logs(FakeLoki()), "k8s-read": k8s(kube=kube)}, "http://logs-agent:8203", Budget())
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as http:
        reply = await call_agent(http, await discover(http, "http://logs-agent:8203"), REQUEST, 10)
    report = SpecialistReport.model_validate(reply.data)
    assert {t["function"]["name"] for t in llm.requests[0]["tools"]} >= {"get_pod_logs"}
    assert "get_events" not in {t["function"]["name"] for t in llm.requests[0]["tools"]}
    assert report.findings[0].tool == "get_pod_logs" and report.suspected_service == "checkout"


async def test_a_k8s_endpoint_that_is_down_only_costs_its_tools():
    llm = FakeLLM([say({"summary": "metrics only", "findings": []})])
    app = metrics_agent.build(llm, {"metrics-mcp": build_metrics(FakeProm()), "k8s-read": "http://127.0.0.1:9/mcp"}, URL, Budget())
    report = await ask(app)
    assert "k8s-read was not reachable, so its tools were not used." in report.open_questions
    assert "list_pods" not in {t["function"]["name"] for t in llm.requests[0]["tools"]}


async def test_deploy_history_helps_find_a_bad_release():
    kube = FakeKube.shop()
    bad_deploy(kube, minutes_ago=2)
    llm = FakeLLM([use_tools(("get_deploy_history", {})), say({"summary": "s", "findings": []})])
    app = metrics_agent.build(llm, {"metrics-mcp": build_metrics(FakeProm()), "k8s-read": k8s(kube=kube)}, URL, Budget())
    await ask(app)
    (tool_msg,) = [m for m in llm.requests[1]["messages"] if m["role"] == "tool"]
    assert "v1.1.0" in tool_msg["content"] and '"minutes_ago": 2.0' in tool_msg["content"]
