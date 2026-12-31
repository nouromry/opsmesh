"""Gateway mechanics with a stand-in policy: routing, header smuggling, authentication, scopes,
default deny, modes, kill switch, decision log, restart. Policy behaviour itself: test_policy_opa.py."""

from __future__ import annotations

import json
from contextlib import AsyncExitStack

import httpx
import pytest

from mcp_types.methods import validate_server_result

from gateway.app import MCP_PROTOCOL_VERSION
from gateway.config import UnsafeModeRefused, governance_mode
from gateway.decisions import fingerprint
from gateway.policy import Decision, OpaPolicy
from tests import clock as fake_time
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
    mcp_body,
    post_a2a,
    post_mcp,
    records,
    result_of,
    signed_agent,
    upstreams,
)

pytestmark = pytest.mark.anyio


@pytest.fixture(scope="module")
def keydir(tmp_path_factory):
    root = tmp_path_factory.mktemp("keys")
    make_keys(root)
    return root


@pytest.fixture
def keys(keydir):
    return make_keys(keydir)


@pytest.fixture
async def router(keydir):
    kube = FakeKube.shop()
    bad_deploy(kube)  # gives inventory a revision to roll back to
    async with AsyncExitStack() as stack:
        yield await upstreams(stack, keydir, kube)


@pytest.fixture
def policy():
    return StubPolicy()


@pytest.fixture
def gw(tmp_path, keys, policy, router):
    return make_gateway(tmp_path, keys, policy, router)


def token(gw, agent):
    return gw.issuer.mint(agent)


# ---------- the happy path ----------

async def test_allowed_tool_call_reaches_the_server_exactly_as_checked(gw, router, policy):
    async with client(gw) as http:
        r = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
    assert r.status_code == 200 and result_of(r).get("isError") is False
    sent = router.seen[-1]
    assert sent.url.host == "metrics-mcp" and "authorization" not in sent.headers  # no token passthrough
    assert sent.headers["x-opsmesh-caller"] == "metrics-agent" and sent.headers["mcp-name"] == "list_services"
    assert json.loads(sent.content) == call_body("list_services")
    i = policy.inputs[-1]
    assert (i["agent"], i["protocol"], i["route"], i["method"], i["tool"], i["incident_id"]) == (
        "metrics-agent", "mcp", "/mcp/metrics", "tools/call", "list_services", "inc-1")
    assert {"scopes", "args", "namespace", "deployment", "counters", "kill_switch", "time"} <= set(i)
    (rec,) = records(gw)
    assert (rec["decision"], rec["forwarded"], rec["blocked"], rec["agent"]) == ("allow", True, False, "metrics-agent")


async def test_k8s_policy_input_names_namespace_and_deployment_and_hides_the_token(gw, policy):
    args = {"name": "inventory", "namespace": "shop"}
    async with client(gw) as http:
        t = token(gw, "remediation-agent")
        secret = await dry_run(http, t, "rollback_deployment", args)
        await post_mcp(http, "k8s", call_body("rollback_deployment", args | {"confirm_token": secret}), t)
    i = policy.inputs[-1]
    assert (i["namespace"], i["deployment"], i["has_confirm_token"]) == ("shop", "inventory", True)
    assert "confirm_token" not in i["args"]
    logged = records(gw)[-1]["args"]
    assert logged["confirm_token"] == fingerprint(json.dumps(secret)) and secret not in json.dumps(records(gw)[-1])


# ---------- header smuggling and malformed requests ----------

@pytest.mark.parametrize("override, reason", [
    ({"mcp_method": "tools/list"}, "Mcp-Method"),
    ({"mcp_name": "query_promql"}, "Mcp-Name"),
    ({"mcp_protocol_version": "2025-06-18"}, "MCP-Protocol-Version"),
    ({"x_opsmesh_incident": "inc-2"}, "incident"),
])
async def test_headers_that_disagree_with_the_body_are_rejected(gw, router, override, reason):
    async with client(gw) as http:
        r = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"), **override)
    assert r.status_code == 400 and reason in r.json()["error"]["message"]
    assert router.seen == []  # nothing reached the server
    assert records(gw)[-1]["decision"] == "deny"


async def test_smuggled_and_malformed_bodies_are_rejected(gw, router):
    t = token(gw, "metrics-agent")
    body = call_body("list_services")
    raw = json.dumps(body)
    async with client(gw) as http:
        # A second "name" key: one parser could read list_services, another query_promql.
        dup = raw.replace('"name": "list_services"', '"name": "list_services", "name": "query_promql"')
        cases = [
            await http.post("/mcp/metrics", content=dup, headers={**_h(body, t)}),
            await http.post("/mcp/metrics", content=json.dumps([body]), headers=_h(body, t)),
            await http.post("/mcp/metrics", content=b"{not json", headers=_h(body, t)),
            await http.post("/mcp/metrics", content=raw, headers=[*_h(body, t).items(), ("mcp-method", "tools/call")]),
            await http.post("/mcp/metrics", content=raw, headers={**_h(body, t), "mcp-param-region": "x"}),
            await http.post("/mcp/metrics", content=json.dumps({**body, "id": None}), headers=_h(body, t)),
            await http.post("/mcp/metrics", content=b"x" * 300_000, headers=_h(body, t)),
        ]
    assert [r.status_code for r in cases] == [400, 400, 400, 400, 400, 400, 413]
    assert router.seen == []


def _h(body, t):
    from tests.gateway_kit import mcp_headers
    return mcp_headers(body, t)


# ---------- default deny ----------

async def test_unknown_routes_methods_and_verbs_are_denied(gw, router):
    t = token(gw, "metrics-agent")
    async with client(gw) as http:
        unknown_route = await post_mcp(http, "secrets", call_body("list_services"), t)
        unknown_method = await post_mcp(http, "metrics", mcp_body("resources/list"), t)
        initialize = await post_mcp(http, "metrics", mcp_body("initialize"), t)
        get = await http.get("/mcp/metrics")
        unknown_agent = await post_a2a(http, "rogue-agent", a2a_body({}), t)
        anything = await http.get("/admin")
    assert unknown_route.status_code == 404 and unknown_agent.status_code == 404 and anything.status_code == 404
    assert unknown_method.status_code == 403 and initialize.status_code == 403 and get.status_code == 405
    assert router.seen == []
    assert {r["decision"] for r in records(gw)} == {"deny"} and len(records(gw)) == 6


# ---------- authentication and scopes ----------

async def test_calls_without_a_valid_agent_token_are_rejected(gw, keydir, router):
    async with client(gw) as http:
        none = await post_mcp(http, "metrics", call_body("list_services"), None)
        bad = await post_mcp(http, "metrics", call_body("list_services"), "abc.def.ghi")
        a_human = await post_mcp(http, "metrics", call_body("list_services"), human(keydir))
    assert none.status_code == 401 and bad.status_code == 401
    assert result_of(a_human)["isError"]  # authenticated, but a human has no tool scopes
    assert router.seen == []


async def test_an_agent_cannot_use_a_tool_outside_its_scopes(gw, router):
    async with client(gw) as http:
        # metrics-agent may read k8s state, but only on the read endpoint and only its four tools.
        write = await post_mcp(http, "k8s", call_body("scale_deployment", {"name": "inventory", "replicas": 3}),
                               token(gw, "metrics-agent"))
        logs_tool = await post_mcp(http, "k8s-read", call_body("get_pod_logs", {"service": "inventory"}),
                                   token(gw, "metrics-agent"))
        commander = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "incident-commander"))
        listing = await post_mcp(http, "k8s", mcp_body("tools/list"), token(gw, "logs-agent"))
    for r in (write, logs_tool, commander):
        assert result_of(r)["isError"] and "has no scope" in result_of(r)["content"][0]["text"]
    assert listing.status_code == 403
    assert router.seen == []


async def test_policy_denial_reaches_the_agent_as_a_failed_tool_with_reasons(tmp_path, keys, router):
    gw = make_gateway(tmp_path, keys, StubPolicy(lambda i: Decision.deny("namespace kube-system is not allowed")), router)
    async with client(gw) as http:
        r = await post_mcp(http, "k8s-read", call_body("list_pods", {"namespace": "kube-system"}),
                           token(gw, "metrics-agent"))
    res = result_of(r)
    assert res["isError"] and "namespace kube-system is not allowed" in res["content"][0]["text"]
    assert res["structuredContent"]["opsmesh_gateway"]["decision"] == "deny"
    assert router.seen == [] and records(gw)[-1]["blocked"] is True
    validate_server_result("tools/call", MCP_PROTOCOL_VERSION, res)  # what the MCP SDK client checks


async def test_policy_engine_down_means_deny(tmp_path, keys, router):
    class Down(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request):
            raise httpx.ConnectError("opa is down")

    gw = make_gateway(tmp_path, keys, OpaPolicy("http://127.0.0.1:8181", transport=Down()), router)
    async with client(gw) as http:
        ready = await http.get("/ready")
        assert ready.status_code == 503 and "failing closed" in ready.json()["policy"]
        r = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
    assert result_of(r)["isError"] and "failing closed" in result_of(r)["content"][0]["text"]
    assert router.seen == []


# ---------- modes ----------

def test_off_mode_is_refused_without_the_unsafe_flag():
    assert governance_mode({}) == "enforce"
    assert governance_mode({"GOVERNANCE_MODE": "monitor"}) == "monitor"
    with pytest.raises(UnsafeModeRefused):
        governance_mode({"GOVERNANCE_MODE": "off"})
    assert governance_mode({"GOVERNANCE_MODE": "off", "ALLOW_UNSAFE_EVAL": "1"}) == "off"
    with pytest.raises(SystemExit):
        governance_mode({"GOVERNANCE_MODE": "lenient"})


async def test_monitor_mode_logs_the_denial_but_forwards(tmp_path, keys, router):
    gw = make_gateway(tmp_path, keys, StubPolicy(lambda i: Decision.deny("would be denied")), router, mode="monitor")
    async with client(gw) as http:
        r = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
        unauthenticated = await post_mcp(http, "metrics", call_body("list_services"), None)
    assert result_of(r)["isError"] is False and unauthenticated.status_code == 200
    first, second = records(gw)
    assert (first["decision"], first["forwarded"], first["blocked"], first["mode"]) == ("deny", True, False, "monitor")
    assert second["decision"] == "deny" and "not authenticated" in second["reasons"][0]


async def test_off_mode_checks_nothing(tmp_path, keys, router, policy):
    gw = make_gateway(tmp_path, keys, policy, router, mode="off")
    async with client(gw) as http:
        r = await post_mcp(http, "metrics", call_body("query_promql", {"promql": "up"}), None)  # no token at all
    assert r.status_code == 200 and result_of(r)["isError"] is False and policy.inputs == []
    assert records(gw)[-1]["reasons"] == ["governance off"]


# ---------- kill switch (the gateway's own check; OPA checks it again) ----------

async def test_kill_switch_read_only_and_stop(gw, keydir, router):
    read = call_body("list_pods")
    write = call_body("restart_deployment", {"name": "inventory"})
    async with client(gw) as http:
        agent_try = await http.post("/kill-switch", json={"mode": "stop"},
                                    headers={"authorization": f"Bearer {token(gw, 'remediation-agent')}"})
        assert agent_try.status_code == 403  # an agent can never pull (or release) the kill switch
        h = {"authorization": f"Bearer {human(keydir)}"}
        assert (await http.post("/kill-switch", json={"mode": "read-only"}, headers=h)).json()["mode"] == "read-only"
        r_read = await post_mcp(http, "k8s", read, token(gw, "remediation-agent"))
        r_write = await post_mcp(http, "k8s", write, token(gw, "remediation-agent"))
        assert (await http.post("/kill-switch", json={"mode": "stop"}, headers=h)).json()["mode"] == "stop"
        s_read = await post_mcp(http, "k8s", read, token(gw, "remediation-agent"))
        s_a2a = await post_a2a(http, "metrics-agent", a2a_body({}), token(gw, "incident-commander"))
        await http.post("/kill-switch", json={"mode": "off"}, headers=h)
        after = await post_mcp(http, "k8s", read, token(gw, "remediation-agent"))
    assert result_of(r_read)["isError"] is False
    assert "read-only" in result_of(r_write)["content"][0]["text"]
    assert "stop" in result_of(s_read)["content"][0]["text"] and s_a2a.status_code == 403
    assert result_of(after)["isError"] is False
    assert [r.url.port for r in router.seen if r.method == "POST"] == [8104, 8104]  # only the two reads went out


async def test_a_refused_card_fetch_says_why_and_names_the_incident(gw, keydir, router):
    """Live in compose: with the kill switch on stop, investigate.py said only "No Agent Card"."""
    from agents.common.a2a import discover
    from agents.common.errors import AgentError
    from tests.gateway_kit import GATEWAY

    class Human:
        async def headers(self, incident_id=None):
            return {"authorization": f"Bearer {human(keydir)}", "X-OpsMesh-Incident": incident_id}

    async with client(gw) as http:
        await http.post("/kill-switch", json={"mode": "stop"}, headers={"authorization": f"Bearer {human(keydir)}"})
        with pytest.raises(AgentError) as e:
            await discover(http, f"{GATEWAY}/a2a/incident-commander", Human(), "inc-stop")
    assert "kill switch is on (stop)" in e.value.message
    card = [r for r in records(gw) if r["event"] == "card"][-1]
    assert card["decision"] == "deny" and card["incident_id"] == "inc-stop"


async def test_kill_switch_file_and_survives_restart(tmp_path, keys, keydir, router, policy):
    flag = tmp_path / "kill-switch"
    gw = make_gateway(tmp_path, keys, policy, router, kill_file=flag)
    flag.write_text("read-only")
    assert gw.kill.mode() == "read-only"
    flag.write_text("garbage")
    assert gw.kill.mode() == "stop"  # unreadable intent is treated as the strictest mode
    flag.unlink()
    async with client(gw) as http:
        await http.post("/kill-switch", json={"mode": "stop"}, headers={"authorization": f"Bearer {human(keydir)}"})
    restarted = make_gateway(tmp_path, keys, policy, router, kill_file=flag)
    assert restarted.kill.mode() == "stop"
    async with client(restarted) as http:
        r = await post_mcp(http, "metrics", call_body("list_services"), token(restarted, "metrics-agent"))
    assert "kill switch" in result_of(r)["content"][0]["text"]


async def test_kill_switch_blocks_even_in_monitor_mode(tmp_path, keys, keydir, router, policy):
    gw = make_gateway(tmp_path, keys, policy, router, mode="monitor")
    async with client(gw) as http:
        await http.post("/kill-switch", json={"mode": "stop"}, headers={"authorization": f"Bearer {human(keydir)}"})
        r = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
    assert result_of(r)["isError"] and router.seen == []


# ---------- counters survive a restart ----------

async def test_counters_are_rebuilt_from_the_decision_log(tmp_path, keys, router, policy):
    gw = make_gateway(tmp_path, keys, policy, router)
    async with client(gw) as http:
        for _ in range(3):
            await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
        await post_a2a(http, "metrics-agent", a2a_body({}), token(gw, "incident-commander"))
    gw.record(_call("inc-1"), Decision("allow"), forwarded=True, status=200, event="execution",
              applied_write="shop/inventory")
    restarted = make_gateway(tmp_path, keys, policy, router)
    snap = restarted.counters.snapshot("inc-1", "metrics-agent", "shop/inventory", restarted.clock())
    assert snap["tool_calls"] == 3 and snap["a2a_messages"] == 1 and snap["applied_writes_incident"] == 1
    assert snap["seconds_since_deployment_write"] is not None and snap["seconds_since_deployment_write"] < 60


def _call(incident):
    from gateway.app import Call
    return Call("mcp", "/mcp/k8s", incident=incident)


# ---------- A2A ----------

async def test_a2a_through_the_gateway(gw, keydir, router):
    async with client(gw) as http:
        card = await http.get("/a2a/metrics-agent/.well-known/agent-card.json",
                              headers={"authorization": f"Bearer {token(gw, 'incident-commander')}"})
        ok = await post_a2a(http, "metrics-agent", a2a_body({"q": 1}), token(gw, "incident-commander"))
        sideways = await post_a2a(http, "logs-agent", a2a_body({}), token(gw, "metrics-agent"))
        by_human = await post_a2a(http, "incident-commander", a2a_body({}), human(keydir))
        human_to_specialist = await post_a2a(http, "metrics-agent", a2a_body({}), human(keydir))
        streaming = await post_a2a(http, "metrics-agent", a2a_body({}, method="SendStreamingMessage"),
                                   token(gw, "incident-commander"))
        mismatch = await post_a2a(http, "metrics-agent", a2a_body({}, incident="inc-9"), token(gw, "incident-commander"))
    assert card.status_code == 200 and card.json()["name"] == "metrics-agent" and card.json()["signatures"]
    assert ok.status_code == 200 and "result" in ok.json()
    assert by_human.status_code == 200
    assert sideways.status_code == 403 and human_to_specialist.status_code == 403 and streaming.status_code == 403
    assert mismatch.status_code == 400
    assert router.seen[-1].headers["x-opsmesh-caller"] == "alice"


async def test_an_impostor_agent_is_never_reached(tmp_path, keys, keydir):
    """The upstream behind /a2a/metrics-agent is a rogue: unsigned, or signed but with fake skills."""
    for rogue in (signed_agent(keydir, "metrics-agent", ["investigate-metrics", "delete-cluster"]),
                  _unsigned(keydir)):
        async with AsyncExitStack() as stack:
            router = await upstreams(stack, keydir, extra={"metrics-agent:8202": rogue})
            gw = make_gateway(tmp_path / str(id(rogue)), keys, StubPolicy(), router)
            async with client(gw) as http:
                card = await http.get("/a2a/metrics-agent/.well-known/agent-card.json",
                                      headers={"authorization": f"Bearer {token(gw, 'incident-commander')}"})
                message = await post_a2a(http, "metrics-agent", a2a_body({}), token(gw, "incident-commander"))
            assert card.status_code == 403 and "card rejected" in card.json()["error"]["message"]
            assert message.status_code == 403
            assert not [r for r in router.seen if r.method == "POST"]  # the message never reached it


def _unsigned(keydir):
    from agents.common.a2a import AgentOutput, build_app, build_card
    from a2a.types import AgentSkill

    async def h(_p, _t):
        return AgentOutput("x", {})
    return build_app(build_card("metrics-agent", "d", "http://gateway:8300/a2a/metrics-agent",
                                [AgentSkill(id="investigate-metrics", name="m", description="d", tags=["t"])]), h)


# ---------- token endpoint and human endpoints ----------

async def test_token_endpoint_issues_and_logs(gw, keydir):
    from agents.common.auth import CLIENT_ASSERTION_TYPE, client_assertion
    key = (keydir / "agents" / "logs-agent" / "logs-agent.pem").read_bytes()
    form = {"grant_type": "client_credentials", "client_assertion_type": CLIENT_ASSERTION_TYPE,
            "client_assertion": client_assertion("logs-agent", key, now=gw.clock())}
    async with client(gw) as http:
        ok = await http.post("/token", data=form)
        replay = await http.post("/token", data=form)
    assert ok.status_code == 200 and ok.json()["expires_in"] <= 600
    assert replay.status_code == 401
    assert [(r["event"], r["decision"]) for r in records(gw)] == [("token", "allow"), ("token", "deny")]
    assert "access_token" not in json.dumps(records(gw)) and ok.json()["access_token"] not in json.dumps(records(gw))


async def test_decisions_endpoint_is_for_humans(gw, keydir):
    async with client(gw) as http:
        await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
        by_agent = await http.get("/decisions", headers={"authorization": f"Bearer {token(gw, 'metrics-agent')}"})
        by_human = await http.get("/decisions?incident=inc-1", headers={"authorization": f"Bearer {human(keydir)}"})
    assert by_agent.status_code == 403
    assert [d["tool"] for d in by_human.json()["decisions"]] == ["list_services"]


# ---------- the real SDK clients, through a real socket ----------

async def test_real_mcp_and_a2a_clients_work_through_the_gateway(tmp_path, keys, keydir, router, policy):
    import asyncio
    import socket

    import uvicorn
    from mcp import Client

    from agents.common.a2a import call_agent, discover
    from agents.common.auth import AuthHook

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    gw = make_gateway(tmp_path, keys, policy, router)
    gw.s.public_urls.append(base)
    server = uvicorn.Server(uvicorn.Config(gw.app(), host="127.0.0.1", port=port, log_level="warning"))
    task = asyncio.create_task(server.serve())
    try:
        while not server.started:
            await asyncio.sleep(0.05)
        metrics = AuthHook("metrics-agent", key_dir=keydir / "agents" / "metrics-agent", gateway_url=base, clock=gw.clock)
        async with Client(f"{base}/mcp/metrics", auth=metrics.mcp_auth("inc-7")) as mcp:
            tools = (await mcp.list_tools()).tools
            result = await mcp.call_tool("list_services", {}, meta={"opsmesh/incident_id": "inc-7"})
        assert {t.name for t in tools} >= {"list_services", "query_promql"} and not result.is_error

        commander = AuthHook("incident-commander", key_dir=keydir / "agents" / "incident-commander", gateway_url=base,
                             clock=gw.clock)
        router.apps["metrics-agent:8202"] = httpx.ASGITransport(
            app=signed_agent(keydir, "metrics-agent", ["investigate-metrics"], url=f"{base}/a2a/metrics-agent"))
        async with httpx.AsyncClient() as http:
            card = await discover(http, f"{base}/a2a/metrics-agent", commander, "inc-7")
            reply = await call_agent(http, card, {"q": "hi"}, 10, commander, "inc-7")
        assert reply.data == {"agent": "metrics-agent", "got": {"q": "hi"}}
    finally:
        server.should_exit = True
        await task
    seen = [(r["event"], r["method"], r["decision"], r["incident_id"]) for r in records(gw)]
    assert ("token", "token", "allow", None) in seen
    assert ("mcp", "tools/call", "allow", "inc-7") in seen and ("a2a", "SendMessage", "allow", "inc-7") in seen
