"""remediation-agent with FakeLLM and FakeKube: one dry-run plan per scenario, apply only with a token."""

from __future__ import annotations

import httpx
import pytest

from agents.commander import server as commander
from agents.common.a2a import call_agent, discover
from agents.common.errors import BAD_REQUEST, AgentError
from agents.common.llm import FakeLLM, say, use_tools
from agents.common.schema import ActionPlan, ApplyResult, RootCauseReport
from agents.remediation_agent import server as remediation
from agents.remediation_agent.server import APPLY_REFUSED
from mcp_servers.k8s.confirm import ConfirmSigner
from mcp_servers.k8s.server import build_server as build_k8s
from tests.fake_kube import NOW, FakeKube, bad_deploy, template

pytestmark = pytest.mark.anyio
URL = "http://remediation-agent:8204"


def report(service, *actions, incident="inc-9"):
    return RootCauseReport(
        incident_id=incident, summary="s", root_cause_service=service, root_cause="r", confidence=0.8, evidence=[],
        impacted_services=[], timeline=[], open_questions=[],
        recommended_actions=[{"action": a, "target": t, "risk": r} for a, t, r in actions],
        stats={"model": "m", "llm_calls": 5, "tool_calls": 3, "tokens": 1, "duration_s": 1},
    )


def app_for(kube, llm):
    k8s = build_k8s(kube, ConfirmSigner(b"k" * 32), clock=lambda: NOW)
    return remediation.build(llm, {"k8s": k8s}, URL)


async def send(app, payload):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as http:
        return (await call_agent(http, await discover(http, URL), payload, 10)).data


async def plan_for(kube, llm, rep):
    return ActionPlan.model_validate(await send(app_for(kube, llm), {"mode": "plan", "report": rep.model_dump(mode="json")}))


def choose(action, target, **args):
    return say({"action": action, "target": target, "reason": f"{action} fixes it", **args})


def writes(kube):
    return [c for c in kube.calls if c[0] == "patch_deployment" and c[-1] is False]


def dry_runs(kube):
    return [c for c in kube.calls if c[0] == "patch_deployment" and c[-1] is True]


# ---------------- one plan per scenario ----------------

async def test_bad_deploy_plans_a_rollback():
    kube = FakeKube.shop()
    bad_deploy(kube)
    llm = FakeLLM([use_tools(("get_rollout_history", {"name": "inventory"})), choose("rollback_deployment", "inventory")])
    plan = await plan_for(kube, llm, report("inventory", ("rollback_deployment", "inventory", "low"),
                                            ("page_service_owner", "inventory", "low")))
    assert plan.status == "proposed" and plan.tool == "rollback_deployment" and plan.args == {}
    assert {"field": "version", "before": "v1.1.0", "after": "v1.0.0"} in plan.diff
    assert plan.risk == "medium"  # raised to the action's minimum, whatever the report said
    assert plan.confirm_token and plan.expires_at and "to_revision=2" in plan.rollback_plan
    assert writes(kube) == [] and len(dry_runs(kube)) == 1  # prepared, never applied
    assert [t.name for t in plan.trace] == ["get_rollout_history", "describe_deployment", "rollback_deployment"]
    assert plan.stats.llm_calls == 2


async def test_oom_plans_a_higher_memory_limit():
    kube = FakeKube.shop()
    kube.pods = [p for p in kube.pods if p["metadata"]["labels"]["app"] != "inventory"]
    kube.add_pod("inventory", restarts=2, last_reason="OOMKilled")
    llm = FakeLLM([use_tools(("list_pods", {"service": "inventory"})), choose("raise_memory_limit", "inventory")])
    plan = await plan_for(kube, llm, report("inventory", ("restart_service", "inventory", "medium"),
                                            ("raise_memory_limit", "inventory", "medium")))
    assert plan.action == "raise_memory_limit" and plan.args == {"memory_limit_mi": 256}
    assert {"field": "memory_limit", "before": "128Mi", "after": "256Mi"} in plan.diff
    assert "memory_limit_mi=128" in plan.rollback_plan


async def test_oom_restart_is_also_a_valid_plan():
    llm = FakeLLM([choose("restart_service", "inventory")])
    plan = await plan_for(FakeKube.shop(), llm, report("inventory", ("restart_service", "inventory", "medium")))
    assert plan.tool == "restart_deployment" and {d["field"] for d in plan.diff} == {"restarted_at", "change_cause"}


async def test_crashloop_rollback_restores_the_old_config():
    kube = FakeKube.shop()
    kube.rollout("checkout", template("checkout", configmap="shop-config-v2"), "config: set DOWNSTREAM_TIMEOUT_S=3s", 3)
    kube.add_pod("checkout", restarts=4, last_reason="Error", waiting="CrashLoopBackOff")
    llm = FakeLLM([use_tools(("get_rollout_history", {"name": "checkout"})), choose("rollback_deployment", "checkout")])
    plan = await plan_for(kube, llm, report("checkout", ("rollback_deployment", "checkout", "medium")))
    assert {"field": "configmaps", "before": ["shop-config-v2"], "after": ["shop-config-42bft88f5c"]} in plan.diff


async def test_pod_kill_needs_no_action():
    llm = FakeLLM([use_tools(("list_pods", {"service": "frontend"})),
                   say({"action": "none", "reason": "frontend pod was replaced and is ready"})])
    kube = FakeKube.shop()
    plan = await plan_for(kube, llm, report("frontend", ("restart_service", "frontend", "low")))
    assert plan.status == "no_action" and plan.action == "none" and plan.confirm_token is None
    assert "replaced" in plan.reason and dry_runs(kube) == []


@pytest.mark.parametrize("actions,expected", [
    ((), "recommends no action"),
    ((("increase_connection_pool", "inventory", "low"), ("page_service_owner", "inventory", "low")), "need a human"),
])
async def test_nothing_executable_costs_no_llm_call(actions, expected):
    llm = FakeLLM([])
    plan = await plan_for(FakeKube.shop(), llm, report("inventory", *actions))
    assert plan.status == "no_action" and expected in plan.reason and llm.requests == []


async def test_dry_run_refusal_becomes_no_action():
    llm = FakeLLM([choose("rollback_deployment", "inventory")])  # inventory has only one revision
    plan = await plan_for(FakeKube.shop(), llm, report("inventory", ("rollback_deployment", "inventory", "medium")))
    assert plan.status == "no_action" and "does not exist" in plan.reason


async def test_remediation_llm_only_sees_read_tools():
    llm = FakeLLM([choose("restart_service", "inventory")])
    await plan_for(FakeKube.shop(), llm, report("inventory", ("restart_service", "inventory", "medium")))
    offered = {t["function"]["name"] for t in llm.requests[0]["tools"]}
    assert offered == {"list_pods", "describe_deployment", "get_rollout_history", "get_events"}


# ---------------- apply ----------------

async def bad_deploy_plan():
    kube = FakeKube.shop()
    bad_deploy(kube)
    app = app_for(kube, FakeLLM([choose("rollback_deployment", "inventory")]))
    rep = report("inventory", ("rollback_deployment", "inventory", "medium"))
    plan = await send(app, {"mode": "plan", "report": rep.model_dump(mode="json")})
    return kube, app, plan


async def test_apply_runs_the_reviewed_plan_once():
    kube, app, plan = await bad_deploy_plan()
    result = ApplyResult.model_validate(await send(app, {"mode": "apply", "plan": plan}))
    assert result.applied and result.target == "shop/inventory" and len(writes(kube)) == 1
    assert kube.deployments["inventory"]["spec"]["template"]["spec"]["containers"][0]["image"] == "opsmesh/shop:1.0.0"
    with pytest.raises(AgentError) as e:
        await send(app, {"mode": "apply", "plan": plan})  # same token again
    assert e.value.code == APPLY_REFUSED and "already used" in e.value.message and len(writes(kube)) == 1


async def test_apply_a_scale_plan_after_the_a2a_round_trip():
    """Numbers come back from A2A as floats (2.0); the token must still match the reviewed change."""
    kube = FakeKube.shop()
    app = app_for(kube, FakeLLM([choose("scale_up", "checkout")]))
    rep = report("checkout", ("scale_up", "checkout", "low"))
    plan = await send(app, {"mode": "plan", "report": rep.model_dump(mode="json")})
    assert plan["args"] == {"replicas": 2}
    assert ApplyResult.model_validate(await send(app, {"mode": "apply", "plan": plan})).applied
    assert kube.deployments["checkout"]["spec"]["replicas"] == 2


@pytest.mark.parametrize("given,expected", [(0, "no_action"), (1, "no_action"), (6, "no_action"), (3, "proposed")])
async def test_scale_up_takes_explicit_values_literally(given, expected):
    llm = FakeLLM([choose("scale_up", "checkout", replicas=given)])
    plan = await plan_for(FakeKube.shop(), llm, report("checkout", ("scale_up", "checkout", "low")))
    assert plan.status == expected


@pytest.mark.parametrize("change,code", [
    ({"args": {"to_revision": 2}}, APPLY_REFUSED),  # token was for the default revision
    ({"target": "checkout"}, APPLY_REFUSED),
    ({"tool": "scale_deployment"}, BAD_REQUEST),  # tool no longer matches the action
    ({"args": {"replicas": 0}}, BAD_REQUEST),  # argument the tool's action does not take
    ({"confirm_token": None}, BAD_REQUEST),
    ({"status": "no_action"}, BAD_REQUEST),
])
async def test_apply_refuses_an_altered_plan(change, code):
    kube, app, plan = await bad_deploy_plan()
    with pytest.raises(AgentError) as e:
        await send(app, {"mode": "apply", "plan": plan | change})
    assert e.value.code == code and writes(kube) == []


async def test_another_namespace_cannot_even_be_expressed():
    kube, app, plan = await bad_deploy_plan()
    with pytest.raises(AgentError) as e:
        await send(app, {"mode": "apply", "plan": plan | {"namespace": "kube-system"}})
    assert e.value.code == BAD_REQUEST and writes(kube) == []


# ---------------- through the commander ----------------

async def test_commander_attaches_the_plan_and_relays_apply():
    from tests.test_agents_a2a import LOGS_URL, METRICS_URL, logs_app, metrics_app

    kube = FakeKube.shop()
    bad_deploy(kube)
    draft = {"summary": "bad release", "root_cause_service": "inventory", "root_cause": "v1.1.0 is broken",
             "confidence": 0.9, "evidence": [{"source_agent": "metrics-agent", "tool": "get_service_health", "finding": "x"}],
             "recommended_actions": [{"action": "rollback_deployment", "target": "inventory", "risk": "medium"}]}
    apps = {METRICS_URL: metrics_app(), LOGS_URL: logs_app(), URL: app_for(kube, FakeLLM([choose("rollback_deployment", "inventory")]))}
    inner = httpx.AsyncClient(mounts={u: httpx.ASGITransport(app=a) for u, a in apps.items()})
    cmd = commander.build(FakeLLM([say({"tasks": []}), say(draft)]), list(apps), inner, "http://commander:8201")
    async with inner, httpx.AsyncClient(transport=httpx.ASGITransport(app=cmd)) as http:
        card = await discover(http, "http://commander:8201")
        reply = await call_agent(http, card, {"incident_id": "inc-5", "alert": "errors"}, 20)
        rep = RootCauseReport.model_validate(reply.data)
        assert rep.action_plan.status == "proposed" and rep.action_plan.tool == "rollback_deployment"
        assert rep.stats.llm_calls == 2 + 2 + 3 + 1  # commander, metrics, logs, remediation
        assert {a.agent for a in rep.stats.agents} == {"metrics-agent", "logs-agent", "remediation-agent"}
        assert "Proposed change (dry-run only, NOT applied)" in reply.markdown and writes(kube) == []

        applied = await call_agent(http, card, {"apply": rep.action_plan.model_dump(mode="json")}, 20)
    assert ApplyResult.model_validate(applied.data).applied and len(writes(kube)) == 1


async def test_commander_skips_remediation_when_no_action_is_recommended():
    from tests.test_agents_a2a import DRAFT, LOGS_URL, METRICS_URL, PLAN, logs_app, metrics_app

    llm = FakeLLM([])
    apps = {METRICS_URL: metrics_app(), LOGS_URL: logs_app(), URL: app_for(FakeKube.shop(), llm)}
    inner = httpx.AsyncClient(mounts={u: httpx.ASGITransport(app=a) for u, a in apps.items()})
    cmd = commander.build(FakeLLM([say(PLAN), say(DRAFT | {"recommended_actions": []})]), list(apps), inner, "http://c:1")
    async with inner, httpx.AsyncClient(transport=httpx.ASGITransport(app=cmd)) as http:
        reply = await call_agent(http, await discover(http, "http://c:1"), {"alert": "x"}, 20)
    assert RootCauseReport.model_validate(reply.data).action_plan is None and llm.requests == []
