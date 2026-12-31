"""The gateway with the real policy: OPA runs policies/ (skipped when opa is not installed)."""

from __future__ import annotations

import json
import subprocess
from contextlib import AsyncExitStack

import jwt
import pytest

from agents.common.auth import AUDIENCE, ISSUER
from gateway.app import Call
from gateway.policy import Decision, OpaPolicy
from tests.conftest import POLICIES, opa_binary
from tests import clock as fake_time
from tests.fake_kube import FakeKube, bad_deploy
from tests.gateway_kit import (
    a2a_body,
    call_body,
    client,
    dry_run,
    make_gateway,
    make_keys,
    post_a2a,
    post_mcp,
    records,
    result_of,
    upstreams,
)

pytestmark = [pytest.mark.anyio, pytest.mark.opa]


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
def gw(tmp_path, keys, router, opa_url):
    gateway = make_gateway(tmp_path, keys, OpaPolicy(opa_url), router)
    gateway.version = "sha256:test"
    return gateway


def token(gw, agent, scopes=None):
    """A genuine issuer token; `scopes` overrides the registry (to reach the policy past the scope precheck)."""
    if scopes is None:
        return gw.issuer.mint(agent)
    now = int(gw.clock())
    claims = {"iss": ISSUER, "sub": agent, "aud": AUDIENCE, "kind": "agent", "iat": now, "exp": now + 300,
              "jti": f"t{now}", "scope": " ".join(scopes)}
    return jwt.encode(claims, gw.keys.issuer_private, algorithm="ES256")


def text(r):
    return result_of(r)["content"][0]["text"]


def test_rego_unit_tests_pass_with_full_coverage(opa_url):
    out = subprocess.run([opa_binary(), "test", str(POLICIES), "--coverage", "--format=json"],
                         capture_output=True, text=True, timeout=120)
    assert out.returncode == 0, out.stdout[-2000:] + out.stderr[-2000:]
    assert json.loads(out.stdout)["coverage"] == 100


def test_policy_data_matches_the_mcp_servers():
    """Every tool the servers offer is classified in data.json, and nothing else is."""
    from tests.gateway_kit import ROUTE_TOOLS

    routes = json.loads((POLICIES / "data.json").read_text())["governance"]["routes"]
    assert {r: sorted(v["read"] + list(v["write"])) for r, v in routes.items()} == {
        r: sorted(t) for r, t in ROUTE_TOOLS.items()}


async def test_read_allowed_and_logged_with_policy_version(gw):
    async with client(gw) as http:
        r = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
    assert result_of(r)["isError"] is False
    (rec,) = records(gw)
    assert rec["decision"] == "allow" and rec["reasons"] == ["read tool within the agent's scopes"]
    assert rec["policy_version"] == "sha256:test" and rec["decision_ms"] is not None


async def test_unknown_tool_is_denied_by_policy(gw, router):
    async with client(gw) as http:
        r = await post_mcp(http, "k8s", call_body("delete_namespace", {"name": "shop"}),
                           token(gw, "remediation-agent", ["mcp:k8s:delete_namespace"]))
    assert "unknown tool delete_namespace" in text(r) and router.seen == []
    assert records(gw)[-1]["risk"] == "high"


async def test_namespace_outside_shop_is_denied(gw, router):
    async with client(gw) as http:
        r = await post_mcp(http, "k8s-read", call_body("list_pods", {"namespace": "kube-system"}),
                           token(gw, "metrics-agent"))
    assert "namespace kube-system is not allowed" in text(r) and router.seen == []


async def test_only_the_remediation_agent_may_dry_run_writes(gw, router):
    args = {"name": "inventory"}
    async with client(gw) as http:
        by_logs = await post_mcp(http, "k8s", call_body("restart_deployment", args),
                                 token(gw, "logs-agent", ["mcp:k8s:restart_deployment"]))
        by_remediation = await post_mcp(http, "k8s", call_body("restart_deployment", args),
                                        token(gw, "remediation-agent"))
    assert "logs-agent may not use write tools" in text(by_logs)
    out = result_of(by_remediation)
    assert out["isError"] is False and out["structuredContent"]["mode"] == "dry_run"


async def test_apply_needs_approval(gw, router):
    async with client(gw) as http:
        t = token(gw, "remediation-agent")
        secret = await dry_run(http, t, "rollback_deployment", {"name": "inventory"})
        r = await post_mcp(http, "k8s", call_body("rollback_deployment", {"name": "inventory", "confirm_token": secret}), t)
    rec = records(gw)[-1]
    assert (rec["decision"], rec["risk"], rec["forwarded"], rec["status"]) == ("require_approval", "high", False, 202)
    assert result_of(r)["isError"] and len(router.seen) == 1  # only the dry-run reached k8s-mcp


async def test_tool_call_budget_holds_across_a_restart(tmp_path, keys, router, opa_url):
    gw = make_gateway(tmp_path, keys, OpaPolicy(opa_url), router)
    async with client(gw) as http:
        for _ in range(12):
            ok = await post_mcp(http, "metrics", call_body("list_services"), token(gw, "metrics-agent"))
            assert result_of(ok)["isError"] is False
    restarted = make_gateway(tmp_path, keys, OpaPolicy(opa_url), router)
    async with client(restarted) as http:
        over = await post_mcp(http, "metrics", call_body("list_services"), token(restarted, "metrics-agent"))
        other_incident = await post_mcp(http, "metrics", call_body("list_services", incident="inc-2"),
                                        token(restarted, "metrics-agent"), incident="inc-2")
    assert "budget: metrics-agent already made 12 of its 12 tool calls for incident inc-1" in text(over)
    assert result_of(other_incident)["isError"] is False


async def test_a2a_message_budget(gw):
    async with client(gw) as http:
        replies = [await post_a2a(http, "metrics-agent", a2a_body({}), token(gw, "incident-commander"))
                   for _ in range(13)]
    assert [r.status_code for r in replies] == [200] * 12 + [403]
    assert "already used 12 of its 12 A2A messages" in replies[-1].json()["error"]["message"]


async def test_blast_radius_after_an_applied_write(gw, router):
    gw.record(Call("mcp", "/mcp/k8s", incident="inc-1"), Decision("allow"), forwarded=True, status=200,
              event="execution", applied_write="shop/checkout")
    async with client(gw) as http:
        t = token(gw, "remediation-agent")
        first = await dry_run(http, t, "restart_deployment", {"name": "inventory"})
        second = await dry_run(http, t, "restart_deployment", {"name": "checkout"}, incident="inc-2")
        same_incident = await post_mcp(http, "k8s", call_body("restart_deployment", {"name": "inventory",
                                       "confirm_token": first}), t)
        same_deployment = await post_mcp(http, "k8s", call_body("restart_deployment", {"name": "checkout",
                                         "confirm_token": second}, incident="inc-2"), t, incident="inc-2")
    assert "blast radius: incident inc-1 already had 1 applied change" in text(same_incident)
    assert "shop/checkout was changed" in text(same_deployment)
    assert len(router.seen) == 2  # the two dry-runs; no apply reached k8s-mcp
