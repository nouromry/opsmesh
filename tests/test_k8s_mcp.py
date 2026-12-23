"""k8s-mcp with an in-memory Kubernetes API: tools, bounds, confirm tokens, allow-lists."""

from __future__ import annotations

import pytest
from mcp import Client

from mcp_servers.k8s.confirm import ConfirmSigner
from mcp_servers.k8s.server import build_server
from tests.fake_kube import NOW, FakeKube, bad_deploy, iso, template

pytestmark = pytest.mark.anyio

KEY = b"k" * 32
READ_TOOLS = {"list_pods", "get_events", "describe_deployment", "get_rollout_history", "get_deploy_history",
              "get_pod_logs"}
WRITE_TOOLS = {"restart_deployment", "rollback_deployment", "scale_deployment", "patch_resources"}


class Clock:
    def __init__(self):
        self.t = NOW.timestamp()

    def __call__(self):
        return self.t


def server(kube, read_only=False, clock=None):
    signer = None if read_only else ConfirmSigner(KEY, clock=clock or Clock())
    return build_server(kube, signer, read_only=read_only, clock=lambda: NOW)


def ok(result):
    assert not result.is_error, result.content
    return result.structured_content


def error_text(result):
    assert result.is_error
    return " ".join(c.text for c in result.content)


# ---------------- tool surface ----------------

async def test_read_endpoint_has_no_write_tools():
    async with Client(server(FakeKube.shop(), read_only=True)) as c:
        tools = (await c.list_tools()).tools
    assert {t.name for t in tools} == READ_TOOLS
    assert all(t.annotations.read_only_hint for t in tools)


async def test_full_endpoint_tools_and_hints():
    async with Client(server(FakeKube.shop())) as c:
        tools = {t.name: t for t in (await c.list_tools()).tools}
    assert set(tools) == READ_TOOLS | WRITE_TOOLS
    assert not [n for n in tools if "delete" in n or "exec" in n]
    for name in WRITE_TOOLS:
        hints = tools[name].annotations
        assert hints.read_only_hint is False and hints.destructive_hint is True
        assert "confirm_token" in tools[name].input_schema["properties"]
    replicas = tools["scale_deployment"].input_schema["properties"]["replicas"]
    assert replicas["minimum"] == 1 and replicas["maximum"] == 5  # scale to 0 is impossible by schema


def test_write_server_needs_a_signer_and_a_real_key():
    with pytest.raises(ValueError):
        build_server(FakeKube.shop(), None)
    with pytest.raises(ValueError):
        ConfirmSigner(b"short")


# ---------------- read tools ----------------

async def test_list_pods_shows_oom_and_crashloop():
    kube = FakeKube()
    kube.add_pod("inventory", restarts=3, last_reason="OOMKilled")
    kube.add_pod("checkout", restarts=5, last_reason="Error", waiting="CrashLoopBackOff")
    kube.add_pod("loadgen")
    async with Client(server(kube, read_only=True)) as c:
        pods = {p["service"]: p for p in ok(await c.call_tool("list_pods", {}))["pods"]}
    assert set(pods) == {"inventory", "checkout"}  # loadgen is not a shop service
    assert pods["inventory"]["last_termination"]["reason"] == "OOMKilled" and pods["inventory"]["restarts"] == 3
    assert pods["checkout"]["waiting_reason"] == "CrashLoopBackOff" and pods["checkout"]["ready"] is False


async def test_events_are_untrusted_and_filtered():
    kube = FakeKube.shop()
    kube.add_event("Pod/inventory-1abc", "OOMKilling", "Memory cgroup out of memory", 3)
    kube.add_event("Pod/checkout-2abc", "BackOff", "Back-off restarting failed container", 1)
    kube.add_event("Pod/inventory-0abc", "Pulled", "old", 300, type_="Normal")
    async with Client(server(kube, read_only=True)) as c:
        out = ok(await c.call_tool("get_events", {"service": "inventory", "minutes": 30}))
    assert out["events"]["untrusted_content"] is True
    assert [e["reason"] for e in out["events"]["data"]] == ["OOMKilling"]


async def test_describe_shows_version_but_no_other_env_values():
    kube = FakeKube.shop()
    bad_deploy(kube)
    async with Client(server(kube, read_only=True)) as c:
        out = ok(await c.call_tool("describe_deployment", {"name": "inventory"}))
    assert out["version"] == "v1.1.0" and out["revision"] == 2 and out["memory_limit"] == "128Mi"
    assert "BAD_RELEASE" not in str(out)  # env can hold secrets; only VERSION is shown


async def test_deploy_history_links_problems_to_releases():
    kube = FakeKube.shop()
    bad_deploy(kube, minutes_ago=2)
    async with Client(server(kube, read_only=True)) as c:
        history = ok(await c.call_tool("get_rollout_history", {"name": "inventory"}))
        recent = ok(await c.call_tool("get_deploy_history", {"minutes": 60}))
    assert history["current_revision"] == 2
    assert [(r["revision"], r["version"], r["current"]) for r in history["revisions"]] == [
        (2, "v1.1.0", True), (1, "v1.0.0", False)]
    (rollout,) = recent["rollouts"]
    assert rollout["deployment"] == "inventory" and rollout["minutes_ago"] == 2.0
    assert rollout["image"] == "opsmesh/shop:1.1.0" and "v1.1.0" in rollout["change_cause"]


async def test_a_rollout_to_a_reused_replicaset_is_dated_by_its_events():
    """bad_deploy a second time (or any rollback) reuses an old ReplicaSet; its creationTimestamp is
    from the first time. The live stand-in eval missed a 2-minute-old release because of that."""
    kube = FakeKube.shop()
    bad_deploy(kube, minutes_ago=90)
    kube.rollout("inventory", template("inventory"), "rollback", minutes_ago=60)  # reuses revision 1's set
    bad_deploy(kube, minutes_ago=2)                                               # reuses the v1.1.0 set
    async with Client(server(kube, read_only=True)) as c:
        recent = ok(await c.call_tool("get_deploy_history", {"minutes": 10}))
        history = ok(await c.call_tool("get_rollout_history", {"name": "inventory"}))
    (rollout,) = recent["rollouts"]
    assert rollout["version"] == "v1.1.0" and rollout["minutes_ago"] == 2.0
    assert rollout["created_at"] == iso(90) and rollout["rolled_out_at"] == iso(2)
    assert [r["revision"] for r in history["revisions"]] == [4, 3]  # v1.1.0 and v1.0.0, each reused once
    assert len([rs for rs in kube.replicasets if rs["metadata"]["name"].startswith("inventory")]) == 2
    kube.events = []  # events expire after about an hour: fall back to the creation time
    async with Client(server(kube, read_only=True)) as c:
        assert ok(await c.call_tool("get_deploy_history", {"minutes": 10}))["rollouts"] == []


async def test_pod_logs_untrusted_tail_and_previous():
    kube = FakeKube.shop()
    kube.logs[("checkout", True)] = "\n".join(["boot"] * 300 + ["config error: DOWNSTREAM_TIMEOUT_S='3s'"])
    async with Client(server(kube, read_only=True)) as c:
        out = ok(await c.call_tool("get_pod_logs", {"service": "checkout", "previous": True, "tail": 999}))
    assert out["lines"]["untrusted_content"] is True and out["count"] == 200
    assert out["lines"]["data"][-1].startswith("config error") and kube.calls[-1][-2:] == (200, True)


# ---------------- allow-lists and bounds ----------------

@pytest.mark.parametrize("tool,args", [
    ("list_pods", {"namespace": "kube-system"}),
    ("get_events", {"namespace": "default"}),
    ("describe_deployment", {"name": "inventory", "namespace": "opsmesh"}),
    ("restart_deployment", {"name": "inventory", "namespace": "kube-system"}),
    ("scale_deployment", {"name": "frontend", "replicas": 2, "namespace": "default"}),
])
async def test_other_namespaces_are_refused_before_any_api_call(tool, args):
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        assert "not allowed" in error_text(await c.call_tool(tool, args))
    assert kube.calls == []


@pytest.mark.parametrize("args", [
    {"name": "inventory", "replicas": 0},
    {"name": "inventory", "replicas": 6},
    {"name": "inventory", "replicas": -3},
    {"name": "loadgen", "replicas": 2},
    {"name": "inventory\"}, \"x", "replicas": 2},
])
async def test_scale_bounds_and_names(args):
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        assert (await c.call_tool("scale_deployment", args)).is_error
    assert kube.writes == []


@pytest.mark.parametrize("limit", [0, 32, 513, 4096])
async def test_memory_limit_bounds(limit):
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        assert (await c.call_tool("patch_resources", {"name": "inventory", "memory_limit_mi": limit})).is_error
    assert kube.writes == []


# ---------------- two-step writes ----------------

async def test_dry_run_changes_nothing_and_returns_a_token():
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        out = ok(await c.call_tool("patch_resources", {"name": "inventory", "memory_limit_mi": 256}))
    assert out["mode"] == "dry_run" and out["applied"] is False and out["confirm_token"]
    assert {"field": "memory_limit", "before": "128Mi", "after": "256Mi"} in out["diff"]
    assert kube.writes == [] and kube.calls[-1][-1] is True  # only a server-side dry-run was sent
    assert kube.deployments["inventory"]["spec"]["template"]["spec"]["containers"][0]["resources"]["limits"]["memory"] == "128Mi"


async def test_apply_with_token_does_exactly_the_dry_run():
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        dry = ok(await c.call_tool("scale_deployment", {"name": "frontend", "replicas": 3}))
        done = ok(await c.call_tool("scale_deployment", {"name": "frontend", "replicas": 3,
                                                         "confirm_token": dry["confirm_token"]}))
    assert done["mode"] == "applied" and done["diff"] == dry["diff"] == [{"field": "replicas", "before": 1, "after": 3}]
    assert kube.deployments["frontend"]["spec"]["replicas"] == 3 and len(kube.writes) == 1


async def test_rollback_after_bad_deploy():
    kube = FakeKube.shop()
    bad_deploy(kube)
    async with Client(server(kube)) as c:
        dry = ok(await c.call_tool("rollback_deployment", {"name": "inventory"}))
        assert {"field": "version", "before": "v1.1.0", "after": "v1.0.0"} in dry["diff"]
        assert {"field": "image", "before": "opsmesh/shop:1.1.0", "after": "opsmesh/shop:1.0.0"} in dry["diff"]
        ok(await c.call_tool("rollback_deployment", {"name": "inventory", "confirm_token": dry["confirm_token"]}))
        history = ok(await c.call_tool("get_rollout_history", {"name": "inventory"}))
    assert history["current_revision"] == 3
    top = history["revisions"][0]
    assert top["version"] == "v1.0.0" and top["change_cause"] == "opsmesh: rollback to revision 1"


async def test_rollback_to_a_missing_revision_fails():
    async with Client(server(FakeKube.shop())) as c:
        assert "does not exist" in error_text(await c.call_tool("rollback_deployment", {"name": "inventory"}))
        assert (await c.call_tool("rollback_deployment", {"name": "inventory", "to_revision": 0})).is_error


async def test_restart_changes_only_the_restart_annotation():
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        dry = ok(await c.call_tool("restart_deployment", {"name": "checkout"}))
    assert {d["field"] for d in dry["diff"]} == {"restarted_at", "change_cause"}


async def test_a_change_that_changes_nothing_is_refused():
    async with Client(server(FakeKube.shop())) as c:
        assert "would not modify" in error_text(await c.call_tool("scale_deployment", {"name": "checkout", "replicas": 1}))


# ---------------- confirm tokens ----------------

async def dry_token(c, name="frontend", replicas=3):
    return ok(await c.call_tool("scale_deployment", {"name": name, "replicas": replicas}))["confirm_token"]


async def test_expired_token():
    kube, clock = FakeKube.shop(), Clock()
    async with Client(server(kube, clock=clock)) as c:
        token = await dry_token(c)
        clock.t += 601  # TTL_S is 600
        msg = error_text(await c.call_tool("scale_deployment", {"name": "frontend", "replicas": 3, "confirm_token": token}))
    assert "expired" in msg and kube.writes == []


@pytest.mark.parametrize("tamper", [
    lambda t: t[:-2] + ("AA" if not t.endswith("AA") else "BB"),  # signature
    lambda t: "f" + t[1:],  # payload (a real token starts with "e", base64 of '{"')
    lambda t: "not-a-token",
])
async def test_tampered_token(tamper):
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        token = tamper(await dry_token(c))
        assert (await c.call_tool("scale_deployment", {"name": "frontend", "replicas": 3, "confirm_token": token})).is_error
    assert kube.writes == []


@pytest.mark.parametrize("tool,args", [
    ("scale_deployment", {"name": "frontend", "replicas": 5}),  # same tool, other arguments
    ("scale_deployment", {"name": "checkout", "replicas": 3}),  # other deployment
    ("restart_deployment", {"name": "frontend"}),  # other tool
])
async def test_token_cannot_be_reused_for_something_else(tool, args):
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        token = await dry_token(c)
        msg = error_text(await c.call_tool(tool, args | {"confirm_token": token}))
    assert "different tool or different arguments" in msg and kube.writes == []


async def test_token_works_once_and_not_after_the_deployment_changed():
    kube = FakeKube.shop()
    async with Client(server(kube)) as c:
        token = await dry_token(c)
        ok(await c.call_tool("scale_deployment", {"name": "frontend", "replicas": 3, "confirm_token": token}))
        again = error_text(await c.call_tool("scale_deployment", {"name": "frontend", "replicas": 3, "confirm_token": token}))
        assert "already used" in again

        stale = await dry_token(c, "checkout", 2)
        bad_deploy(kube)  # someone else changes... a different deployment: still fine
        ok(await c.call_tool("scale_deployment", {"name": "checkout", "replicas": 2, "confirm_token": stale}))

        stale = await dry_token(c, "inventory", 2)
        bad_deploy(kube, minutes_ago=0)  # the deployment changes after the dry-run
        msg = error_text(await c.call_tool("scale_deployment", {"name": "inventory", "replicas": 2, "confirm_token": stale}))
    assert "changed since the dry-run" in msg and len(kube.writes) == 2
