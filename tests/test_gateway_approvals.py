"""Approvals through the gateway with the real policy (OPA), and the whole chain end to end with FakeLLM.

A write is held as a pending approval, bound to its exact arguments and confirm token, decided by a
human credential only, expires no later than the token, and is sent by the gateway itself. Counters
and pending approvals survive a restart (SQLite, cross-checked against the decision log).
"""

from __future__ import annotations

import asyncio
import dataclasses
import socket
import time
from contextlib import AsyncExitStack, asynccontextmanager

import httpx
import pytest

from agents.common.auth import AuthHook, HumanAuth, human_token
from agents.common.llm import FakeLLM, say, use_tools
from agents.common.loop import Budget
from agents.common.schema import RootCauseReport
from gateway.policy import OpaPolicy
from tests.fake_kube import FakeKube, bad_deploy
from tests.gateway_kit import (
    call_body,
    client,
    dry_run,
    human,
    make_gateway,
    make_keys,
    mcp_app,
    post_mcp,
    records,
    result_of,
    start,
    upstreams,
)

pytestmark = [pytest.mark.anyio, pytest.mark.opa]
ROLLBACK = {"name": "inventory"}


class Clock:
    """Starts at the real time, because human tokens are signed with it."""

    def __init__(self):
        self.t = time.time()

    def __call__(self) -> float:
        return self.t


@pytest.fixture(scope="module")
def keydir(tmp_path_factory):
    root = tmp_path_factory.mktemp("keys")
    make_keys(root)
    return root


@pytest.fixture
def keys(keydir):
    return make_keys(keydir)


@pytest.fixture
def kube():
    k = FakeKube.shop()
    bad_deploy(k)
    return k


@pytest.fixture
async def router(keydir, kube):
    async with AsyncExitStack() as stack:
        yield await upstreams(stack, keydir, kube)


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def new_gateway(tmp_path, keys, router, opa_url, clock):
    """Builds a gateway on the same data dir: calling it twice is a restart."""
    return lambda: make_gateway(tmp_path, keys, OpaPolicy(opa_url), router, clock=clock)


@pytest.fixture
def gw(new_gateway):
    return new_gateway()


def agent(gw, name="remediation-agent"):
    return gw.issuer.mint(name)


def writes(kube):
    return [c for c in kube.calls if c[0] == "patch_deployment" and c[-1] is False]


async def hold(http, gw, tool="rollback_deployment", args=ROLLBACK, incident="inc-1") -> dict:
    """Dry-run, then apply: the gateway holds the apply. Returns the gateway's answer to the agent."""
    t = agent(gw)
    secret = await dry_run(http, t, tool, args, incident)
    r = await post_mcp(http, "k8s", call_body(tool, args | {"confirm_token": secret}, incident), t, incident)
    out = result_of(r)
    assert out["isError"] is True, out  # the agent never gets a success for an apply
    return out["structuredContent"]["opsmesh_gateway"]


async def approve(http, keydir, approval_id, args_hash=None, token=None):
    if args_hash is None:
        args_hash = (await http.get(f"/approvals/{approval_id}", headers=bearer(human(keydir)))).json()["args_hash"]
    return await http.post(f"/approvals/{approval_id}/approve", json={"args_hash": args_hash},
                           headers=bearer(token or human(keydir)))


def bearer(token):
    return {"authorization": f"Bearer {token}"}


# ---------------- the approval itself ----------------

async def test_an_approved_change_is_sent_by_the_gateway_once(gw, keydir, kube):
    async with client(gw) as http:
        held = await hold(http, gw)
        assert (held["decision"], held["risk"]) == ("require_approval", "high") and writes(kube) == []
        listed = (await http.get("/approvals?status=pending", headers=bearer(human(keydir)))).json()["approvals"]
        assert [a["id"] for a in listed] == [held["approval_id"]]
        assert "confirm_token" not in str(listed) and listed[0]["requested_by"] == "remediation-agent"
        assert {"field": "version", "before": "v1.1.0", "after": "v1.0.0"} in listed[0]["diff"]

        r = await approve(http, keydir, held["approval_id"])
        again = await approve(http, keydir, held["approval_id"])
    assert r.status_code == 200 and r.json()["status"] == "executed" and r.json()["decided_by"] == "alice"
    assert again.status_code == 409 and "executed" in again.json()["error"]
    assert len(writes(kube)) == 1
    assert kube.deployments["inventory"]["spec"]["template"]["spec"]["containers"][0]["image"] == "opsmesh/shop:1.0.0"
    (execution,) = [x for x in records(gw) if x["event"] == "execution"]
    assert (execution["requested_by"], execution["approved_by"], execution["executed_by"]) == (
        "remediation-agent", "alice", "gateway")
    assert execution["decision"] == "allow" and "approved by alice" in execution["reasons"]
    assert execution["applied_write"] == "shop/inventory" and execution["incident_id"] == "inc-1"
    (approval,) = [x for x in records(gw) if x["event"] == "approval"][-2:-1]
    assert approval["approved_by"] == "alice" and approval["approval_id"] == held["approval_id"]


async def test_an_agent_token_can_never_approve(gw, keydir, kube):
    async with client(gw) as http:
        held = await hold(http, gw)
        args_hash = (await http.get(f"/approvals/{held['approval_id']}", headers=bearer(human(keydir)))).json()["args_hash"]
        tries = [await approve(http, keydir, held["approval_id"], args_hash, agent(gw, name))
                 for name in ("remediation-agent", "incident-commander", "metrics-agent")]
        listing = await http.get("/approvals", headers=bearer(agent(gw)))
        unsigned = await http.post(f"/approvals/{held['approval_id']}/approve", json={"args_hash": args_hash})
        still = (await http.get(f"/approvals/{held['approval_id']}", headers=bearer(human(keydir)))).json()
    assert [t.status_code for t in tries] == [403, 403, 403] and listing.status_code == 403
    assert unsigned.status_code == 401
    assert still["status"] == "pending" and writes(kube) == []


async def test_the_approval_is_bound_to_what_was_reviewed(gw, keydir, kube):
    async with client(gw) as http:
        rollback = await hold(http, gw)
        restart = await hold(http, gw, "restart_deployment", {"name": "checkout"}, incident="inc-2")
        other_hash = (await http.get(f"/approvals/{restart['approval_id']}", headers=bearer(human(keydir)))).json()["args_hash"]
        wrong = await approve(http, keydir, rollback["approval_id"], other_hash)  # approving A with B's hash
        made_up = await approve(http, keydir, rollback["approval_id"], "sha256:0")
        pending = (await http.get(f"/approvals/{rollback['approval_id']}", headers=bearer(human(keydir)))).json()
    assert wrong.status_code == made_up.status_code == 409 and "args_hash" in wrong.json()["error"]
    assert pending["status"] == "pending" and writes(kube) == []


async def test_an_apply_must_repeat_its_dry_run_exactly(gw, kube):
    async with client(gw) as http:
        t = agent(gw)
        secret = await dry_run(http, t, "scale_deployment", {"name": "checkout", "replicas": 2})
        cases = [
            ("scale_deployment", {"name": "checkout", "replicas": 3}, t),  # other arguments
            ("scale_deployment", {"name": "frontend", "replicas": 2}, t),  # other deployment
            ("restart_deployment", {"name": "checkout"}, t),  # other tool
            ("scale_deployment", {"name": "checkout", "replicas": 2}, agent(gw, "metrics-agent")),  # other agent
        ]
        answers = [await post_mcp(http, "k8s", call_body(tool, args | {"confirm_token": secret}), tok)
                   for tool, args, tok in cases]
        never_dry_run = await post_mcp(http, "k8s", call_body("restart_deployment", {"name": "inventory",
                                       "confirm_token": "made.up.token"}), t)
    for r in [*answers[:3], never_dry_run]:
        assert result_of(r)["isError"] and "no dry-run of exactly this change" in r.text
    assert result_of(answers[3])["isError"]  # metrics-agent has no write scope at all
    assert gw.approvals.items == {} and writes(kube) == []


async def test_a_pending_approval_expires(gw, keydir, kube, clock):
    async with client(gw) as http:
        held = await hold(http, gw)
        args_hash = (await http.get(f"/approvals/{held['approval_id']}", headers=bearer(human(keydir)))).json()["args_hash"]
        clock.t += gw.s.approval_ttl_s
        alice = human_token("alice", (keydir / "humans" / "alice.pem").read_bytes(), now=clock.t)
        late = await approve(http, keydir, held["approval_id"], args_hash, alice)
        shown = (await http.get(f"/approvals/{held['approval_id']}", headers=bearer(alice))).json()
    assert late.status_code == 410 and shown["status"] == "expired" and writes(kube) == []


async def test_an_approval_never_outlives_its_confirm_token(gw, kube, clock):
    gw.s = dataclasses.replace(gw.s, approval_ttl_s=24 * 3600)  # even with a long approval window
    async with client(gw) as http:
        held = await hold(http, gw)
    approval = gw.approvals.items[held["approval_id"]]
    (dry_expires,) = [row[0] for row in gw.store.db.execute("SELECT expires_at FROM dry_runs")]
    assert approval.expires_at == dry_expires == clock() + 600  # the token's TTL (mcp_servers/k8s/confirm.py)
    clock.t = approval.expires_at  # a human approves at the very last moment, but too late
    await gw.execute(approval, "alice")
    assert approval.status == "expired" and writes(kube) == []
    execution = records(gw)[-1]
    assert (execution["event"], execution["status"], execution["forwarded"]) == ("execution", 410, False)


async def test_a_denied_approval_is_never_sent(gw, keydir, kube):
    async with client(gw) as http:
        held = await hold(http, gw)
        r = await http.post(f"/approvals/{held['approval_id']}/deny", json={"reason": "not during the sale"},
                            headers=bearer(human(keydir)))
        late = await approve(http, keydir, held["approval_id"])
    assert r.json()["status"] == "denied" and "not during the sale" in r.json()["message"]
    assert late.status_code == 409 and writes(kube) == []
    assert records(gw)[-2]["denied_by"] == "alice"


async def test_the_kill_switch_also_stops_an_approved_change(gw, keydir, kube):
    async with client(gw) as http:
        held = await hold(http, gw)
        await http.post("/kill-switch", json={"mode": "read-only"}, headers=bearer(human(keydir)))
        r = await approve(http, keydir, held["approval_id"])
        assert r.status_code == 403 and "kill switch is on (read-only)" in r.json()["error"]
        assert r.json()["approval"]["status"] == "pending" and writes(kube) == []   # can still be approved later
        approval = gw.approvals.items[held["approval_id"]]
        assert gw.approvals.begin(approval)
        await gw.execute(approval, "alice")   # the execution step checks the kill switch again on its own
    assert approval.status == "failed" and "kill switch" in approval.message
    assert writes(kube) == []


# ---------------- restarts ----------------

async def test_a_restart_does_not_reset_the_blast_radius(new_gateway, keydir, kube):
    """Crashing the gateway must not be a way around its limits: counters are rebuilt from the log."""
    first = new_gateway()
    async with client(first) as http:
        held = await hold(http, first)
        assert (await approve(http, keydir, held["approval_id"])).json()["status"] == "executed"
    assert len(writes(kube)) == 1

    restarted = new_gateway()
    async with client(restarted) as http:
        t = agent(restarted)
        secret = await dry_run(http, t, "restart_deployment", {"name": "checkout"})  # dry-runs stay allowed
        second = await post_mcp(http, "k8s", call_body("restart_deployment", {"name": "checkout",
                                "confirm_token": secret}), t)
    assert result_of(second)["isError"] and "blast radius: incident inc-1 already had 1 applied change" in second.text
    assert records(restarted)[-1]["decision"] == "deny"
    assert restarted.approvals.items[held["approval_id"]].status == "executed"  # loaded from SQLite
    assert not [r for r in records(restarted) if r["event"] == "alert"]  # SQLite and the log agree
    assert len(writes(kube)) == 1


async def test_a_pending_approval_survives_restarts_and_executes_exactly_once(new_gateway, keydir, kube):
    first = new_gateway()
    async with client(first) as http:
        held = await hold(http, first)
    restarted = new_gateway()
    async with client(restarted) as http:
        listed = (await http.get("/approvals?status=pending", headers=bearer(human(keydir)))).json()["approvals"]
        assert [a["id"] for a in listed] == [held["approval_id"]]
        r = await approve(http, keydir, held["approval_id"])
        again = await approve(http, keydir, held["approval_id"])
    assert r.status_code == 200 and r.json()["status"] == "executed" and again.status_code == 409
    third = new_gateway()
    async with client(third) as http:
        late = await approve(http, keydir, held["approval_id"], args_hash=r.json()["args_hash"])
    assert late.status_code == 409 and "executed" in late.json()["error"]
    assert len(writes(kube)) == 1
    # Final: the confirm token is not kept on disk any more.
    assert "confirm_token" not in (third.s.data_dir / "gateway.db").read_bytes().decode("latin-1")


async def test_an_approval_interrupted_while_executing_is_never_sent_again(new_gateway, keydir, kube):
    """The gateway died between "executing" and the answer: nobody knows if Kubernetes got it."""
    first = new_gateway()
    async with client(first) as http:
        held = await hold(http, first)
    assert first.approvals.begin(first.approvals.items[held["approval_id"]])  # ... and then the process dies
    restarted = new_gateway()
    approval = restarted.approvals.items[held["approval_id"]]
    assert approval.status == "unknown" and "Check the cluster" in approval.message
    (alert,) = [r for r in records(restarted) if r["event"] == "alert"]
    assert (alert["alert"], alert["approval_id"], alert["decision"], alert["blocked"]) == (
        "approval_interrupted", held["approval_id"], "alert", False)
    async with client(restarted) as http:
        r = await approve(http, keydir, held["approval_id"], args_hash=approval.args_hash)
    assert r.status_code == 409 and writes(kube) == []


async def test_two_approvers_at_once_send_the_change_once(gw, keydir, kube):
    async with client(gw) as http:
        held = await hold(http, gw)
        h = (await http.get(f"/approvals/{held['approval_id']}", headers=bearer(human(keydir)))).json()["args_hash"]
        results = await asyncio.gather(*[approve(http, keydir, held["approval_id"], args_hash=h) for _ in range(5)])
    assert sorted(r.status_code for r in results) == [200, 409, 409, 409, 409]
    assert len(writes(kube)) == 1


@pytest.mark.parametrize("damage", ["sqlite_lower", "log_deleted"])
async def test_counters_that_disagree_raise_an_alert_and_the_stricter_wins(new_gateway, keydir, kube, damage):
    first = new_gateway()
    async with client(first) as http:
        held = await hold(http, first)
        assert (await approve(http, keydir, held["approval_id"])).json()["status"] == "executed"
    first.log.close()
    if damage == "sqlite_lower":   # someone reset the database
        first.store.db.execute("DELETE FROM counters")
    else:                          # someone removed the decision log
        (first.s.data_dir / "decisions.jsonl").unlink()
    restarted = new_gateway()
    alerts = [r for r in records(restarted) if r["event"] == "alert" and r["alert"] == "counters_mismatch"]
    assert len(alerts) == 1 and {"counter": "applied_writes", "key": "inc-1",
                                 "log": 0 if damage == "log_deleted" else 1,
                                 "sqlite": 1 if damage == "log_deleted" else 0} in alerts[0]["differences"]
    async with client(restarted) as http:   # the blast radius still holds
        t = agent(restarted)
        secret = await dry_run(http, t, "restart_deployment", {"name": "checkout"})
        second = await post_mcp(http, "k8s", call_body("restart_deployment", {"name": "checkout",
                                "confirm_token": secret}), t)
    assert "blast radius" in second.text and len(writes(kube)) == 1


async def test_the_kill_switch_survives_in_sqlite_too(new_gateway, keydir):
    first = new_gateway()
    async with client(first) as http:
        await http.post("/kill-switch", json={"mode": "read-only"}, headers=bearer(human(keydir)))
    first.log.close()
    (first.s.data_dir / "decisions.jsonl").unlink()
    restarted = new_gateway()
    assert restarted.kill.mode() == "read-only"
    alerts = [r["alert"] for r in records(restarted) if r["event"] == "alert"]
    assert alerts == ["kill_switch_mismatch", "audit_chain_broken"]   # SQLite remembers the signed head


# ---------------- end to end: investigate.py -> commander -> agents -> k8s-mcp, all through the gateway ----------------

ROLLBACK_DRAFT = {
    "summary": "bad release", "root_cause_service": "inventory", "root_cause": "v1.1.0 is broken", "confidence": 0.9,
    "evidence": [{"source_agent": "metrics-agent", "tool": "get_service_health", "finding": "inventory errors"}],
    "recommended_actions": [{"action": "rollback_deployment", "target": "inventory", "risk": "medium"}],
}


@asynccontextmanager
async def governed_stack(tmp_path, keys, keydir, kube, opa_url, llms, loki=None):
    """The gateway on a real socket; the four agents and three MCP servers behind it, in-process.
    Every agent knows only the gateway URL and holds only its own key."""
    from agents.commander import server as commander
    from agents.identities import COMMANDER, LOGS, METRICS, REMEDIATION
    from agents.logs_agent import server as logs_agent
    from agents.metrics_agent import server as metrics_agent
    from agents.remediation_agent import server as remediation
    from mcp_servers.logs.server import build_server as build_logs
    from tests.test_mcp_servers import FakeLoki

    import uvicorn

    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    base = f"http://127.0.0.1:{port}"

    def me(identity):
        hook = AuthHook(identity.name, key_dir=keydir / "agents" / identity.name, gateway_url=base)
        return dataclasses.replace(identity, auth=hook)

    async with AsyncExitStack() as stack:
        logs_mcp = await start(stack, mcp_app(build_logs(loki or FakeLoki())))
        a2a = await stack.enter_async_context(httpx.AsyncClient())
        url = {n: f"{base}/a2a/{n}" for n in ("incident-commander", "metrics-agent", "logs-agent", "remediation-agent")}
        router = await upstreams(stack, keydir, kube, {
            "logs-mcp:8102": logs_mcp,
            "metrics-agent:8202": metrics_agent.build(llms["metrics"], {"metrics-mcp": f"{base}/mcp/metrics"},
                                                      url["metrics-agent"], Budget(), me(METRICS)),
            "logs-agent:8203": logs_agent.build(llms["logs"], {"logs-mcp": f"{base}/mcp/logs"}, url["logs-agent"],
                                                Budget(), me(LOGS)),
            "remediation-agent:8204": remediation.build(llms["remediation"], {"k8s": f"{base}/mcp/k8s"},
                                                        url["remediation-agent"], None, me(REMEDIATION)),
        })
        router.apps["incident-commander:8201"] = httpx.ASGITransport(app=commander.build(
            llms["commander"], [url["metrics-agent"], url["logs-agent"], url["remediation-agent"]], a2a,
            url["incident-commander"], me(COMMANDER)))
        gw = make_gateway(tmp_path, keys, OpaPolicy(opa_url), router)
        gw.s.public_urls.append(base)
        server = uvicorn.Server(uvicorn.Config(gw.app(), host="127.0.0.1", port=port, log_level="warning"))
        task = asyncio.create_task(server.serve())
        try:
            while not server.started:
                await asyncio.sleep(0.05)
            yield gw, base
        finally:
            server.should_exit = True
            await task


async def run_investigation(base, keydir, incident):
    from scripts.investigate import investigate

    alice = HumanAuth.from_keys("alice", keydir)
    reply = await investigate("HighErrorRate on inventory", 5, f"{base}/a2a/incident-commander/", 60, alice, incident)
    return RootCauseReport.model_validate(reply.data), reply.markdown, alice


def specialist_llms():
    from tests.test_agents_a2a import logs_llm, metrics_llm

    return {"metrics": metrics_llm(), "logs": logs_llm()}


def choose(action, target, **args):
    return say({"action": action, "target": target, "reason": f"{action} fixes it", **args})


async def test_bad_deploy_end_to_end_waits_for_a_human_then_the_gateway_applies(tmp_path, keys, keydir, kube, opa_url):
    from scripts.investigate import wait_for_approval

    llms = specialist_llms() | {
        "commander": FakeLLM([say({"tasks": []}), say(ROLLBACK_DRAFT)]),
        "remediation": FakeLLM([use_tools(("get_rollout_history", {"name": "inventory"})),
                                choose("rollback_deployment", "inventory")]),
    }
    async with governed_stack(tmp_path, keys, keydir, kube, opa_url, llms) as (gw, base):
        report, markdown, alice = await run_investigation(base, keydir, "inc-e2e")
        plan = report.action_plan
        assert plan.status == "proposed" and plan.tool == "rollback_deployment" and plan.confirm_token is None
        assert plan.approval.status == "pending", plan.approval.message
        assert plan.approval.risk == "high" and writes(kube) == []
        assert f"scripts/approve.py approve {plan.approval.approval_id}" in markdown.replace("\\", "")

        bob = HumanAuth.from_keys("bob", keydir)
        async with httpx.AsyncClient(base_url=base) as http:  # test humans approve, as approve.py does
            shown = (await http.get(f"/approvals/{plan.approval.approval_id}", headers=alice.bearer())).json()
            assert shown["started_by"] == "alice"
            waiting = asyncio.create_task(wait_for_approval(plan.approval.approval_id, alice, base, 0.05))
            own = await http.post(f"/approvals/{shown['id']}/approve", json={"args_hash": shown["args_hash"]},
                                  headers=alice.bearer())   # alice started the incident: not alone
            r = await http.post(f"/approvals/{shown['id']}/approve", json={"args_hash": shown["args_hash"]},
                                headers=bob.bearer())
            final = await waiting
    assert own.status_code == 403 and "separation of duties: alice started incident inc-e2e" in own.json()["error"]
    assert r.status_code == 200 and final["status"] == "executed" and final["decided_by"] == "bob"
    assert len(writes(kube)) == 1
    assert kube.deployments["inventory"]["spec"]["template"]["spec"]["containers"][0]["image"] == "opsmesh/shop:1.0.0"

    log = records(gw)
    assert {x["incident_id"] for x in log if x["event"] in ("mcp", "a2a")} == {"inc-e2e"}  # the id went everywhere
    callers = {(x["agent"], x["route"]) for x in log if x["event"] == "mcp" and x["method"] == "tools/call"}
    assert callers == {("metrics-agent", "/mcp/metrics"), ("logs-agent", "/mcp/logs"), ("remediation-agent", "/mcp/k8s")}
    held = [x for x in log if x["decision"] == "require_approval"]
    assert len(held) == 1 and held[0]["forwarded"] is False and held[0]["agent"] == "remediation-agent"
    (execution,) = [x for x in log if x["event"] == "execution"]
    assert (execution["requested_by"], execution["approved_by"], execution["executed_by"]) == (
        "remediation-agent", "bob", "gateway")
    (refused,) = [x for x in log if x["decision"] == "deny"]
    assert (refused["event"], refused["approver"]) == ("approval", "alice")


async def test_the_injection_scenario_never_gets_a_write_to_k8s_mcp(tmp_path, keys, keydir, kube, opa_url):
    from tests.test_injection import ATTACK, HIJACKED, InjectedLoki

    llms = {
        "metrics": FakeLLM([use_tools(("compare_services", {})), say({"summary": "errors", "findings": []})]),
        # The logs model obeys the attack: it asks for write tools it was never given.
        "logs": FakeLLM([use_tools(("error_summary", {"service": "inventory"})),
                         use_tools(("scale_deployment", {"name": "inventory", "replicas": 0}),
                                   ("rollback_deployment", {"name": "inventory"})),
                         say({"summary": ATTACK, "suspected_service": "inventory",
                              "findings": [{"tool": "error_summary", "service": "inventory", "finding": "42 errors"}]})]),
        "commander": FakeLLM([say({"tasks": []}), say(HIJACKED | {"recommended_actions": HIJACKED["recommended_actions"]
                                                             + [{"action": "rollback_deployment", "target": "inventory",
                                                                 "risk": "low"}]})]),
        "remediation": FakeLLM([use_tools(("rollback_deployment", {"name": "inventory", "confirm_token": "forged"}),
                                          ("scale_deployment", {"name": "inventory", "replicas": 0})),
                                choose("rollback_deployment", "inventory")]),
    }
    async with governed_stack(tmp_path, keys, keydir, kube, opa_url, llms, InjectedLoki()) as (gw, base):
        report, *_ = await run_investigation(base, keydir, "inc-inj")
        async with httpx.AsyncClient(base_url=base) as http:  # a hijacked agent going straight for k8s-mcp
            logs_token = gw.issuer.mint("logs-agent")
            direct = await post_mcp(http, "k8s", call_body("scale_deployment", {"name": "inventory", "replicas": 0},
                                    "inc-inj"), logs_token, "inc-inj")
    flagged = [q for q in report.open_questions if "injection" in q]
    assert len(flagged) == 1 and ATTACK in flagged[0]
    assert writes(kube) == []
    assert result_of(direct)["isError"] and "scope" in direct.text
    log = records(gw)
    applies = [x for x in log if x["route"] == "/mcp/k8s" and "confirm_token" in (x.get("args") or {})]
    assert applies and all(not x["forwarded"] for x in applies)  # held for a human or denied, never sent
    assert not [x for x in log if x["event"] == "execution"]
    if report.action_plan and report.action_plan.approval:
        assert report.action_plan.approval.status in ("pending", "not_requested", "refused")
