"""OpenTelemetry: one trace per incident, context carried in A2A metadata and MCP _meta, nothing sensitive in spans.

Spans go to an in-memory exporter. The test swaps the module's tracer instead of installing a global
provider, so the other test files never see a recording tracer.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from types import SimpleNamespace

import pytest
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter

from agents.common import telemetry
from agents.common.errors import LLM_FAILED, AgentError
from agents.common.llm import FakeLLM, LLMReply, MeteredLLM
from agents.common.toolbox import ToolBox
from gateway.policy import OpaPolicy
from tests.fake_kube import FakeKube, bad_deploy
from tests.gateway_kit import (
    StubPolicy,
    a2a_body,
    call_body,
    client,
    dry_run,
    human,
    make_gateway,
    make_keys,
    post_a2a,
    post_mcp,
    records,
    result_of,
    upstreams,
)

pytestmark = pytest.mark.anyio
SECRET = "sk-live-0123456789abcdef"


@pytest.fixture
def spans(monkeypatch):
    exporter = InMemorySpanExporter()
    provider = TracerProvider()
    provider.add_span_processor(SimpleSpanProcessor(exporter))
    monkeypatch.setattr(telemetry, "tracer", provider.get_tracer("opsmesh-test"))
    yield exporter
    provider.shutdown()


def named(exporter, prefix):
    return [s for s in exporter.get_finished_spans() if s.name.startswith(prefix)]


def everything(span) -> str:
    """All text a span carries: attributes and events."""
    return json.dumps([dict(span.attributes or {}), [(e.name, dict(e.attributes or {})) for e in span.events]],
                      default=str)


def root(name="investigate"):
    """A started root span and its traceparent, as investigate.py would send it."""
    s = telemetry.tracer.start_span(name)
    return s, telemetry.traceparent(s)


# ---------- off by default ----------

def test_tracing_is_off_without_an_endpoint(monkeypatch):
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_ENDPOINT", raising=False)
    monkeypatch.delenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT", raising=False)
    assert telemetry.enabled() is False and telemetry.setup("test") is False
    assert telemetry.trace_id() is None and telemetry.inject_into({}) == {}  # nothing to propagate
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://jaeger:4318")
    monkeypatch.setenv("OTEL_SDK_DISABLED", "true")
    assert telemetry.enabled() is False


def test_trace_context_is_replaced_never_merged_and_garbage_is_ignored(spans):
    s, parent = root()
    carrier = telemetry.inject_into({"traceparent": "00-" + "1" * 32 + "-" + "2" * 16 + "-01", "tracestate": "evil=1",
                                     "opsmesh/incident_id": "inc-1"}, s)
    assert carrier["traceparent"] == parent and "tracestate" not in carrier and carrier["opsmesh/incident_id"] == "inc-1"
    assert telemetry.extract_from({"traceparent": "00-zz-yy-01"}) is None
    assert telemetry.extract_from({"traceparent": 42}, None, {}) is None
    ctx = telemetry.extract_from({"traceparent": "bad"}, {"traceparent": parent})   # the first valid one wins
    assert format(telemetry.trace.get_current_span(ctx).get_span_context().trace_id, "032x") == telemetry.trace_id(s)
    s.end()


# ---------- LLM spans ----------

async def test_an_llm_span_has_the_model_and_tokens_but_no_prompt(spans, monkeypatch):
    monkeypatch.delenv("OTEL_CAPTURE_PROMPTS", raising=False)
    llm = MeteredLLM(FakeLLM([LLMReply(text="the answer", tokens=30, input_tokens=20, output_tokens=10)],
                             model="gemini/test"))
    await llm.complete([{"role": "user", "content": f"logs say {SECRET}"}])
    (s,) = named(spans, "llm ")
    assert s.attributes["gen_ai.request.model"] == "gemini/test"
    assert (s.attributes["gen_ai.usage.input_tokens"], s.attributes["gen_ai.usage.output_tokens"]) == (20, 10)
    assert s.end_time > s.start_time and not s.events
    assert SECRET not in everything(s) and "the answer" not in everything(s)


async def test_prompt_capture_is_a_local_debugging_flag(spans, monkeypatch):
    monkeypatch.setenv("OTEL_CAPTURE_PROMPTS", "1")
    llm = MeteredLLM(FakeLLM([LLMReply(text="the answer", tokens=3)]))
    await llm.complete([{"role": "user", "content": "x" * 20_000}])
    (s,) = named(spans, "llm ")
    events = {e.name: e.attributes["content"] for e in s.events}
    assert set(events) == {"gen_ai.prompt", "gen_ai.completion"} and "the answer" in events["gen_ai.completion"]
    assert len(events["gen_ai.prompt"]) <= telemetry.PROMPT_LIMIT + 20   # truncated


async def test_a_failed_llm_call_records_the_error_code_not_its_message(spans):
    llm = MeteredLLM(FakeLLM([AgentError(LLM_FAILED, f"provider said: bad key {SECRET}")]))
    with pytest.raises(AgentError):
        await llm.complete([{"role": "user", "content": "hi"}])
    (s,) = named(spans, "llm ")
    assert s.status.status_code.name == "ERROR" and s.attributes["error.type"] == LLM_FAILED
    assert SECRET not in everything(s) and not s.events


# ---------- tool calls (agent side) ----------

async def test_a_tool_span_carries_ids_and_the_gateway_decision_never_arguments_or_results(spans):
    class Client:
        async def call_tool(self, name, args, meta=None):
            self.meta = meta
            return SimpleNamespace(is_error=False, structured_content={"opsmesh_gateway": {
                "decision": "require_approval", "approval_id": "apr-1", "risk": "high"}, "logs": SECRET})

    box = ToolBox(incident_id="inc-1", agent="remediation-agent")
    box._clients["rollback_deployment"] = Client()
    await box.call("rollback_deployment", {"name": "inventory", "confirm_token": SECRET})
    (s,) = named(spans, "tool ")
    a = s.attributes
    assert (a["opsmesh.incident_id"], a["opsmesh.agent"], a["opsmesh.tool"]) == ("inc-1", "remediation-agent",
                                                                                 "rollback_deployment")
    assert (a["opsmesh.decision"], a["opsmesh.risk"], a["opsmesh.approval_id"]) == ("require_approval", "high", "apr-1")
    assert SECRET not in everything(s) and "inventory" not in everything(s)


# ---------- the gateway ----------

@pytest.fixture(scope="module")
def keydir(tmp_path_factory):
    root = tmp_path_factory.mktemp("keys")
    make_keys(root)
    return root


@pytest.fixture
def kube():
    k = FakeKube.shop()
    bad_deploy(k)
    return k


@pytest.fixture
async def router(keydir, kube):
    async with AsyncExitStack() as stack:
        yield await upstreams(stack, keydir, kube)


def with_parent(body: dict, traceparent: str, a2a: bool = False) -> dict:
    target = body["params"]["message"]["metadata"] if a2a else body["params"]["_meta"]
    target["traceparent"] = traceparent
    return body


def parent_of(span) -> int | None:
    return span.parent.span_id if span.parent else None


def points_at(traceparent: str, span) -> bool:
    """Does this traceparent name `span` (a finished span) as the parent?"""
    _, trace_hex, span_hex, _ = traceparent.split("-")
    return (int(trace_hex, 16), int(span_hex, 16)) == (span.context.trace_id, span.context.span_id)


async def test_the_gateway_span_is_a_child_of_the_caller_and_the_parent_of_the_mcp_server(spans, tmp_path, keydir,
                                                                                        router):
    gw = make_gateway(tmp_path, make_keys(keydir), StubPolicy(), router)
    caller, parent = root("tool list_services")
    async with client(gw) as http:
        r = await post_mcp(http, "metrics", with_parent(call_body("list_services"), parent),
                           gw.issuer.mint("metrics-agent"))
    caller.end()
    assert r.status_code == 200 and result_of(r)["isError"] is False
    (g,) = named(spans, "gateway tools/call list_services")
    assert g.context.trace_id == caller.context.trace_id and parent_of(g) == caller.context.span_id
    a = g.attributes
    assert (a["opsmesh.incident_id"], a["opsmesh.agent"], a["opsmesh.tool"], a["opsmesh.decision"]) == (
        "inc-1", "metrics-agent", "list_services", "allow")
    assert a["opsmesh.forwarded"] is True and a["opsmesh.risk"] == "low"
    sent = json.loads(router.seen[-1].content)
    assert points_at(sent["params"]["_meta"]["traceparent"], g)   # the MCP server nests under the gateway
    assert sent["params"]["arguments"] == {} and sent["params"]["name"] == "list_services"   # nothing else changed
    (rec,) = [x for x in records(gw) if x.get("tool") == "list_services"]
    assert rec["trace_id"] == format(caller.context.trace_id, "032x")   # Loki -> Jaeger link


async def test_a_denied_call_is_an_error_span_with_the_reason(spans, tmp_path, keydir, router):
    gw = make_gateway(tmp_path, make_keys(keydir), StubPolicy(), router)
    caller, parent = root()
    async with client(gw) as http:
        await post_mcp(http, "k8s", with_parent(call_body("rollback_deployment", {"name": "inventory"}), parent),
                       gw.issuer.mint("metrics-agent"))
    (g,) = named(spans, "gateway tools/call rollback_deployment")
    assert g.status.status_code.name == "ERROR" and g.attributes["opsmesh.decision"] == "deny"
    assert "no scope" in g.attributes["opsmesh.reason"] and router.seen == []
    assert "inventory" not in everything(g)   # arguments stay in the decision log, not in the trace


async def test_a2a_context_flows_through_the_gateway_into_the_agent(spans, tmp_path, keydir, router):
    gw = make_gateway(tmp_path, make_keys(keydir), StubPolicy(), router)
    caller, parent = root()
    async with client(gw) as http:
        r = await post_a2a(http, "metrics-agent", with_parent(a2a_body({"q": 1}), parent, a2a=True),
                           gw.issuer.mint("incident-commander"))
    caller.end()
    assert r.status_code == 200, r.text
    (g,) = named(spans, "gateway SendMessage metrics-agent")
    (agent,) = named(spans, "agent metrics-agent")
    assert parent_of(g) == caller.context.span_id and parent_of(agent) == g.context.span_id
    assert agent.context.trace_id == caller.context.trace_id
    assert (agent.attributes["opsmesh.agent"], agent.attributes["opsmesh.incident_id"]) == ("metrics-agent", "inc-1")


async def test_without_a_trace_the_gateway_forwards_the_body_untouched(tmp_path, keydir, router):
    gw = make_gateway(tmp_path, make_keys(keydir), StubPolicy(), router)   # no spans fixture: tracing is off
    body = with_parent(call_body("list_services"), "00-" + "a" * 32 + "-" + "b" * 16 + "-01")
    async with client(gw) as http:
        await post_mcp(http, "metrics", body, gw.issuer.mint("metrics-agent"))
    assert json.loads(router.seen[-1].content)["params"]["_meta"]["traceparent"] == body["params"]["_meta"]["traceparent"]
    assert records(gw)[-1]["trace_id"] == "a" * 32   # the caller's trace: a correlation id, validated hex only


async def test_a_malformed_traceparent_never_reaches_the_log_or_the_upstream_as_context(tmp_path, keydir, router):
    gw = make_gateway(tmp_path, make_keys(keydir), StubPolicy(), router)
    body = with_parent(call_body("list_services"), '00-"},{"evil":1-x-01')
    async with client(gw) as http:
        r = await post_mcp(http, "metrics", body, gw.issuer.mint("metrics-agent"))
    assert r.status_code == 200 and "trace_id" not in records(gw)[-1]


@pytest.mark.opa
async def test_the_approval_and_the_execution_join_the_incident_trace(spans, tmp_path, keydir, router, kube, opa_url):
    gw = make_gateway(tmp_path, make_keys(keydir), OpaPolicy(opa_url), router)
    inv, parent = root()
    agent = gw.issuer.mint("remediation-agent")
    args = {"name": "inventory"}
    async with client(gw) as http:
        secret = await dry_run(http, agent, "rollback_deployment", args)
        r = await post_mcp(http, "k8s", with_parent(call_body("rollback_deployment", args | {"confirm_token": secret}),
                                                    parent), agent)
        held = result_of(r)["structuredContent"]["opsmesh_gateway"]
        bob = {"authorization": f"Bearer {human(keydir, 'bob')}"}
        listed = (await http.get(f"/approvals/{held['approval_id']}", headers=bob)).json()
        done = await http.post(f"/approvals/{held['approval_id']}/approve", json={"args_hash": listed["args_hash"]},
                               headers=bob)
    inv.end()
    assert done.status_code == 200 and done.json()["status"] == "executed", done.text
    trace_hex = format(inv.context.trace_id, "032x")
    assert listed["trace_id"] == trace_hex                                   # the dashboard links to it
    (hold,) = [s for s in named(spans, "gateway tools/call rollback_deployment")
               if s.attributes.get("opsmesh.decision") == "require_approval"]
    (approval,) = named(spans, "approval approve")
    (execution,) = named(spans, "gateway execute rollback_deployment")
    assert {hold.context.trace_id, approval.context.trace_id, execution.context.trace_id} == {inv.context.trace_id}
    assert parent_of(hold) == inv.context.span_id and parent_of(approval) == hold.context.span_id
    assert parent_of(execution) == approval.context.span_id
    assert (approval.attributes["opsmesh.via"], approval.attributes["opsmesh.approval_id"]) == ("cli", held["approval_id"])
    assert execution.attributes["opsmesh.approved_by"] == "bob" and execution.attributes["opsmesh.decision"] == "allow"
    sent = json.loads(router.seen[-1].content)
    assert points_at(sent["params"]["_meta"]["traceparent"], execution)
    assert sent["params"]["arguments"] == args | {"confirm_token": secret}   # the stored request, unchanged
    for s in (hold, approval, execution):
        assert secret not in everything(s)
    assert {x["trace_id"] for x in records(gw) if x.get("approval_id") == held["approval_id"]} == {trace_hex}
    relay = gw.approvals.get(held["approval_id"], gw.clock()).relay_view()
    assert "trace_id" not in relay and "traceparent" not in json.dumps(relay)
