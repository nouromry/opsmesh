"""The approval relay (the Slack bot's identity) seen from the gateway, with the real policy (OPA).

The relay may list pending approvals as Slack shows them, record where it posted one, and forward
a decision attributed to a Slack user. The gateway checks everything again; the relay can do
nothing else, anywhere.
"""

from __future__ import annotations

import json
import uuid
from contextlib import AsyncExitStack

import jwt
import pytest

from agents.common.auth import AUDIENCE, RELAY_ISSUER, RELAY_TTL_S
from gateway.approvals import Approval
from gateway.policy import OpaPolicy
from tests import clock as fake_time
from tests.fake_kube import FakeKube, bad_deploy
from tests.gateway_kit import call_body, client, dry_run, human, make_gateway, make_keys, post_mcp, records, result_of, upstreams

pytestmark = [pytest.mark.anyio, pytest.mark.opa]
NOUR, BOB, STRANGER = "U0NOUR", "U0BOB", "U0STRANGER"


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


@pytest.fixture
def gw(tmp_path, keydir, router, opa_url):
    approvers = tmp_path / "approvers.json"
    approvers.write_text(json.dumps({"slack": {
        NOUR: {"name": "Nour", "human": "alice", "max_risk": "high"},
        BOB: {"name": "Bob", "human": "bob", "max_risk": "medium"},
    }}), encoding="utf-8")
    g = make_gateway(tmp_path, make_keys(keydir), OpaPolicy(opa_url), router)
    g.approvers.path = approvers
    return g


def relay_token(keydir, name="approvals-bot", ttl=RELAY_TTL_S, kid=None, kind="relay") -> str:
    now = int(fake_time.now())
    pem = (keydir / "relays" / name / f"{name}.pem").read_bytes()
    return jwt.encode({"iss": RELAY_ISSUER, "sub": name, "aud": AUDIENCE, "kind": kind, "iat": now, "exp": now + ttl,
                       "jti": uuid.uuid4().hex}, pem, algorithm="ES256", headers={"kid": kid or name})


def bearer(token):
    return {"authorization": f"Bearer {token}"}


def writes(kube):
    return [c for c in kube.calls if c[0] == "patch_deployment" and c[-1] is False]


async def hold(http, gw, tool="rollback_deployment", args=None, incident="inc-1") -> str:
    args = args or {"name": "inventory"}
    t = gw.issuer.mint("remediation-agent")
    secret = await dry_run(http, t, tool, args, incident)
    r = await post_mcp(http, "k8s", call_body(tool, args | {"confirm_token": secret}, incident), t, incident)
    return result_of(r)["structuredContent"]["opsmesh_gateway"]["approval_id"]


async def view(http, keydir, approval_id) -> dict:
    listed = (await http.get("/relay/approvals", headers=bearer(relay_token(keydir)))).json()["approvals"]
    return next(a for a in listed if a["id"] == approval_id)


async def relay(http, keydir, approval_id, user=NOUR, verb="approve", review_hash=None, confirm="inventory", **extra):
    if review_hash is None:
        review_hash = (await view(http, keydir, approval_id))["review_hash"]
    body = {"verb": verb, "slack_user_id": user, "display_name": "nour.d", "review_hash": review_hash,
            "confirm_text": confirm} | extra
    return await http.post(f"/relay/approvals/{approval_id}/decision", json=body, headers=bearer(relay_token(keydir)))


# ---------- what the relay sees ----------

async def test_the_relay_view_shows_what_slack_shows_and_no_secret(gw, keydir):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        shown = await view(http, keydir, approval_id)
    secret = gw.approvals.items[approval_id].request["params"]["arguments"]["confirm_token"]
    assert "confirm_token" not in shown and "request" not in shown and "token_hash" not in shown
    assert secret not in json.dumps(shown) and gw.approvals.items[approval_id].token_hash not in json.dumps(shown)
    assert (shown["tool"], shown["target"], shown["risk"], shown["confirm_required"], shown["confirm_text"]) == (
        "rollback_deployment", "shop/inventory", "high", True, "inventory")
    assert {"field": "version", "before": "v1.1.0", "after": "v1.0.0"} in shown["diff"]
    assert shown["review_hash"].startswith("sha256:") and shown["requested_by"] == "remediation-agent"


def test_the_relay_view_never_has_a_confirm_token_field():
    """Whatever the approval holds, the relay view is built from an allow-list of fields."""
    a = Approval(id="apr-1", incident_id="i", requested_by="remediation-agent", route="/mcp/k8s", tool="rollback_deployment",
                 args={"name": "inventory", "confirm_token": "SECRET"}, args_hash="h", token_hash="th", diff=[], risk="high",
                 reasons=[], created_at=0, expires_at=1, request={"params": {"arguments": {"confirm_token": "SECRET"}}})
    shown = a.relay_view()
    assert "confirm_token" not in shown and "confirm_token" not in shown["args"] and "SECRET" not in json.dumps(shown)


def test_the_typed_name_is_asked_for_on_the_risks_the_policy_names(tmp_path):
    from pathlib import Path

    from gateway.app import confirm_risks
    assert confirm_risks(Path(__file__).parents[1] / "policies") == ("high",)
    assert confirm_risks(tmp_path) == ("low", "medium", "high")   # no data.json: ask every time


# ---------- relayed decisions ----------

async def test_an_allow_listed_slack_user_approves_and_the_gateway_executes_once(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        r = await relay(http, keydir, approval_id)
        again = await relay(http, keydir, approval_id, review_hash=r.json()["review_hash"])   # a double click
    assert r.status_code == 200 and r.json()["status"] == "executed" and len(writes(kube)) == 1
    assert again.status_code == 409 and "executed by Nour" in again.json()["error"]
    (execution,) = [x for x in records(gw) if x["event"] == "execution"]
    assert (execution["approved_by"], execution["approved_by_name"], execution["approved_via"]) == (
        "slack:U0NOUR", "Nour", "slack")
    (approval,) = [x for x in records(gw) if x["event"] == "approval" and x["decision"] == "allow"]
    assert (approval["slack_display_name"], approval["relayed_by"], approval["approver_name"]) == (
        "nour.d", "approvals-bot", "Nour")


async def test_a_slack_user_not_on_the_gateways_allow_list_is_refused(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        r = await relay(http, keydir, approval_id, user=STRANGER)
        denied = await relay(http, keydir, approval_id, user=STRANGER, verb="deny")
    assert r.status_code == 403 and "slack:U0STRANGER is not on the gateway's approver allow-list" in r.json()["error"]
    assert denied.status_code == 403 and gw.approvals.items[approval_id].status == "pending" and writes(kube) == []


async def test_a_slack_user_cannot_approve_above_their_max_risk(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        r = await relay(http, keydir, approval_id, user=BOB)
    assert r.status_code == 403 and "may approve up to medium risk" in r.json()["error"] and writes(kube) == []


async def test_high_risk_needs_the_deployment_name_typed(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        missing = await relay(http, keydir, approval_id, confirm=None)
        wrong = await relay(http, keydir, approval_id, confirm="checkout")
        ok = await relay(http, keydir, approval_id, confirm=" inventory ")
    assert missing.status_code == wrong.status_code == 403
    assert "needs the deployment name typed" in wrong.json()["error"]
    assert ok.status_code == 200 and len(writes(kube)) == 1


async def test_medium_risk_needs_no_typed_name(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw, "restart_deployment", {"name": "checkout"})
        r = await relay(http, keydir, approval_id, user=BOB, confirm=None)
    assert r.status_code == 200 and r.json()["status"] == "executed"


async def test_a_review_hash_for_something_else_is_refused(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        r = await relay(http, keydir, approval_id, review_hash="sha256:" + "0" * 64)
    assert r.status_code == 409 and "differs from what Slack showed" in r.json()["error"] and writes(kube) == []


async def test_an_expired_approval_cannot_be_approved(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        shown = await view(http, keydir, approval_id)
        gw.approvals.items[approval_id].expires_at = gw.clock() - 1
        r = await relay(http, keydir, approval_id, review_hash=shown["review_hash"])
        after = await view(http, keydir, approval_id)
    assert r.status_code == 410 and after["status"] == "expired" and writes(kube) == []


async def test_a_deny_from_slack_is_final_and_attributed(gw, keydir, kube):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        r = await relay(http, keydir, approval_id, verb="deny", reason="not during the sale")
        late = await relay(http, keydir, approval_id, review_hash=r.json()["review_hash"])
    assert r.json()["status"] == "denied" and r.json()["decided_by"] == "slack:U0NOUR"
    assert "denied by Nour: not during the sale" in r.json()["message"]
    assert late.status_code == 409 and writes(kube) == []


# ---------- separation of duties and solo mode ----------

async def test_the_human_who_started_the_incident_cannot_approve_alone_until_solo_mode(gw, keydir, kube):
    gw.store.incident_started("inc-1", "alice", gw.clock())   # Nour's Slack ID is linked to alice
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        refused = await relay(http, keydir, approval_id)
        assert refused.status_code == 403 and "separation of duties: alice started incident inc-1" in refused.json()["error"]
        assert gw.approvals.items[approval_id].status == "pending"

        by_agent = await http.post("/policy/settings", json={"separation_of_duties": False},
                                   headers=bearer(gw.issuer.mint("remediation-agent")))
        by_relay = await http.post("/policy/settings", json={"separation_of_duties": False},
                                   headers=bearer(relay_token(keydir)))
        solo = await http.post("/policy/settings", json={"separation_of_duties": False}, headers=bearer(human(keydir)))
        r = await relay(http, keydir, approval_id)
        shown = (await http.get("/policy/settings", headers=bearer(human(keydir)))).json()
    assert by_agent.status_code == by_relay.status_code == 403
    assert solo.status_code == 200 and solo.json()["pushed_to_opa"] is True
    assert shown["runtime"] == {"separation_of_duties": False}
    assert r.status_code == 200 and r.json()["status"] == "executed"
    (setting,) = [x for x in records(gw) if x["event"] == "policy_setting" and x["decision"] == "allow"]
    assert (setting["changed_by"], setting["before"], setting["after"]) == ("alice", None, False)
    assert "separation of duties turned off (solo mode) by alice" in setting["reasons"]


async def test_solo_mode_survives_a_restart_and_reaches_opa_again(tmp_path, keydir, router, opa_url, kube):
    first = make_gateway(tmp_path, make_keys(keydir), OpaPolicy(opa_url), router)
    async with client(first) as http:
        await http.post("/policy/settings", json={"separation_of_duties": False}, headers=bearer(human(keydir)))
    await OpaPolicy(opa_url).set_data("opsmesh_runtime", {})   # OPA restarted and forgot it
    restarted = make_gateway(tmp_path, make_keys(keydir), OpaPolicy(opa_url), router)
    restarted.approvers.path = tmp_path / "approvers.json"
    (tmp_path / "approvers.json").write_text(json.dumps({"slack": {NOUR: {"name": "Nour", "human": "alice",
                                                                          "max_risk": "high"}}}), encoding="utf-8")
    restarted.store.incident_started("inc-1", "alice", restarted.clock())
    async with client(restarted) as http:
        approval_id = await hold(http, restarted)
        r = await relay(http, keydir, approval_id)
    assert r.status_code == 200   # the gateway pushed the setting again before deciding
    await OpaPolicy(opa_url).set_data("opsmesh_runtime", {})


# ---------- rate limit ----------

async def test_more_than_five_relayed_approvals_an_hour_are_refused_with_an_alert(gw, keydir, kube):
    for i in range(5):
        gw.approvals.items[f"apr-old{i}"] = Approval(
            id=f"apr-old{i}", incident_id=f"inc-o{i}", requested_by="remediation-agent", route="/mcp/k8s",
            tool="restart_deployment", args={"name": "checkout"}, args_hash="h", token_hash="t", diff=[], risk="medium",
            reasons=[], created_at=gw.clock(), expires_at=gw.clock() + 600, status="executed",
            approved_via="slack", decided_at=gw.clock() - 60)
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        r = await relay(http, keydir, approval_id)
        cli = await http.post(f"/approvals/{approval_id}/approve", headers=bearer(human(keydir, "bob")),
                              json={"args_hash": gw.approvals.items[approval_id].args_hash})
    assert r.status_code == 403 and "relay rate limit: 5 approvals came from Slack" in r.json()["error"]
    (alert,) = [x for x in records(gw) if x["event"] == "alert"]
    assert alert["alert"] == "relay_rate_limit" and alert["approval_id"] == approval_id
    assert cli.status_code == 200   # the limit is on the relay only; a human's own key still works


# ---------- the relay can do nothing else ----------

async def test_the_relay_identity_is_refused_everywhere_else(gw, keydir, router):
    t = bearer(relay_token(keydir))
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        before = len(router.seen)
        attempts = {
            "mcp": await post_mcp(http, "k8s", call_body("list_pods", {}), relay_token(keydir)),
            "a2a": await http.post("/a2a/incident-commander/", json={"jsonrpc": "2.0", "id": 1, "method": "SendMessage",
                                   "params": {}}, headers=t | {"a2a-version": "1.0"}),
            "card": await http.get("/a2a/incident-commander/.well-known/agent-card.json", headers=t),
            "kill-switch": await http.post("/kill-switch", json={"mode": "off"}, headers=t),
            "kill-switch-get": await http.get("/kill-switch", headers=t),
            "decisions": await http.get("/decisions", headers=t),
            "approvals": await http.get("/approvals", headers=t),
            "approval": await http.get(f"/approvals/{approval_id}", headers=t),
            "approve": await http.post(f"/approvals/{approval_id}/approve", json={}, headers=t),
            "pins": await http.get("/pins", headers=t),
            "repin": await http.post("/pins/k8s", json={"hash": "x"}, headers=t),
            "settings": await http.get("/policy/settings", headers=t),
            "token": await http.post("/token", content=b"grant_type=x", headers=t | {
                "content-type": "application/x-www-form-urlencoded"}),
        }
    for name, r in attempts.items():
        refused = r.status_code in (400, 401, 403) or (r.status_code == 200 and result_of(r).get("isError"))
        assert refused, (name, r.status_code, r.text[:200])
    assert len(router.seen) == before   # nothing reached an MCP server or an agent
    assert gw.approvals.items[approval_id].status == "pending"


async def test_relay_endpoints_refuse_humans_agents_and_bad_relay_tokens(gw, keydir):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        h = await http.get("/relay/approvals", headers=bearer(human(keydir)))
        a = await http.get("/relay/approvals", headers=bearer(gw.issuer.mint("remediation-agent")))
        long = await http.get("/relay/approvals", headers=bearer(relay_token(keydir, ttl=3600)))
        impostor = await http.get("/relay/approvals", headers=bearer(relay_token(keydir, kid="other-bot")))
        as_human = await http.get("/relay/approvals", headers=bearer(relay_token(keydir, kind="human")))
        decide = await http.post(f"/relay/approvals/{approval_id}/decision", headers=bearer(human(keydir)),
                                 json={"verb": "approve", "slack_user_id": NOUR})
    assert h.status_code == a.status_code == decide.status_code == 403
    assert long.status_code == impostor.status_code == as_human.status_code == 401


async def test_the_relay_records_where_it_posted_once(gw, keydir):
    t = bearer(relay_token(keydir))
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        first = await http.post(f"/relay/approvals/{approval_id}/message", headers=t,
                                json={"channel": "C0APPROVALS", "ts": "1767225600.000100", "shown_status": "pending"})
        update = await http.post(f"/relay/approvals/{approval_id}/message", headers=t,
                                 json={"channel": "C0APPROVALS", "ts": "1767225600.000100", "shown_status": "executed"})
        elsewhere = await http.post(f"/relay/approvals/{approval_id}/message", headers=t,
                                    json={"channel": "C0OTHER", "ts": "1767225601.000100", "shown_status": "pending"})
        junk = await http.post(f"/relay/approvals/{approval_id}/message", headers=t,
                               json={"channel": "<script>", "ts": "x", "shown_status": "pending"})
        shown = await view(http, keydir, approval_id)
    assert first.status_code == update.status_code == 200 and elsewhere.status_code == 409 and junk.status_code == 400
    assert shown["slack"] == {"channel": "C0APPROVALS", "ts": "1767225600.000100", "shown_status": "executed"}


async def test_a_missing_or_broken_allow_list_means_nobody(gw, keydir, tmp_path):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        (tmp_path / "approvers.json").write_text("{not json", encoding="utf-8")
        broken = await relay(http, keydir, approval_id)
        gw.approvers.path = tmp_path / "missing.json"
        missing = await relay(http, keydir, approval_id)
    assert broken.status_code == missing.status_code == 403
    assert "not on the gateway's approver allow-list" in missing.json()["error"]
