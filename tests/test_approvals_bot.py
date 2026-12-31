"""approvals-bot with a fake Slack client, against the real gateway and the real policy (OPA).

The bot runs as it does in its pod: its own relay key, sync HTTP to the gateway. Its calls run in a
worker thread, and its transport hops back into the test's event loop where the gateway runs.

Time is a fake clock shared by the gateway and the bot's relay tokens: it moves only when a test
moves it, so a slow or paused machine cannot expire a token, a dry-run or an approval mid-test.
"""

from __future__ import annotations

import json
from contextlib import AsyncExitStack
from pathlib import Path

import anyio
import httpx
import pytest

from approvals_bot import relay as bot_relay
from approvals_bot.bot import ApprovalsBot
from approvals_bot.relay import RelayClient
from gateway.app import confirm_risks
from gateway.policy import OpaPolicy
from tests.fake_kube import FakeKube, bad_deploy
from tests.gateway_kit import GATEWAY, call_body, dry_run, make_gateway, make_keys, post_mcp, records, result_of, upstreams

pytestmark = [pytest.mark.anyio, pytest.mark.opa]
NOUR, BOB, STRANGER = "U0NOUR", "U0BOB", "U0STRANGER"
CHANNEL = "C0APPROVALS"


class Clock:
    """Starts at a fixed time (tokens carry it as iat/exp) and moves only when told to."""

    def __init__(self, start: float = 1_800_000_000.0):
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class FakeSlack:
    def __init__(self):
        self.messages: dict[str, dict] = {}   # ts -> latest blocks/text
        self.posts, self.updates, self.ephemeral, self.modals = [], [], [], []
        self._n = 0

    def chat_postMessage(self, channel, text, blocks):
        self._n += 1
        ts = f"17672256{self._n:02d}.000100"
        self.posts.append(ts)
        self.messages[ts] = {"text": text, "blocks": blocks}
        return {"ok": True, "channel": CHANNEL, "ts": ts}

    def chat_update(self, channel, ts, text, blocks):
        assert channel == CHANNEL and ts in self.messages
        self.updates.append(ts)
        self.messages[ts] = {"text": text, "blocks": blocks}
        return {"ok": True}

    def chat_postEphemeral(self, channel, user, text):
        self.ephemeral.append((user, text))
        return {"ok": True}

    def views_open(self, trigger_id, view):
        self.modals.append(view)
        return {"ok": True}

    def text_of(self, ts) -> str:
        return json.dumps(self.messages[ts]["blocks"])

    def button(self, ts, action="approve") -> str:
        for block in self.messages[ts]["blocks"]:
            for el in block.get("elements", []):
                if el.get("action_id") == action:
                    return el["value"]
        raise AssertionError(f"no {action} button on {ts}")


class LoopBridge(httpx.BaseTransport):
    """Sync transport for the bot (in a worker thread) -> the gateway's ASGI app (in the event loop)."""

    def __init__(self, app):
        self.inner = httpx.ASGITransport(app=app)

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        content = request.read()

        async def go():
            r = await self.inner.handle_async_request(httpx.Request(request.method, request.url,
                                                                    headers=request.headers, content=content))
            return httpx.Response(r.status_code, headers=r.headers, content=await r.aread())
        return anyio.from_thread.run(go)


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
def clock():
    return Clock()


@pytest.fixture
def gw(tmp_path, keydir, router, opa_url, clock):
    approvers = tmp_path / "approvers.json"
    approvers.write_text(json.dumps({"slack": {
        NOUR: {"name": "Nour", "human": "alice", "max_risk": "high"},
        BOB: {"name": "Bob", "human": "bob", "max_risk": "medium"},
    }}), encoding="utf-8")
    g = make_gateway(tmp_path, make_keys(keydir), OpaPolicy(opa_url), router, clock=clock)
    g.approvers.path = approvers
    g.relay_confirm_risks = confirm_risks(Path(__file__).parents[1] / "policies")   # as in production
    return g


@pytest.fixture
def slack():
    return FakeSlack()


def new_bot(gw, keydir, slack) -> ApprovalsBot:
    pem = (keydir / "relays" / "approvals-bot" / "approvals-bot.pem").read_bytes()
    client = RelayClient(GATEWAY, "approvals-bot", pem, transport=LoopBridge(gw.app()), clock=gw.clock)
    return ApprovalsBot(slack, client, "#opsmesh-approvals", "http://localhost:8300/dashboard")


@pytest.fixture
def bot(gw, keydir, slack):
    return new_bot(gw, keydir, slack)


async def run(fn, *args):
    return await anyio.to_thread.run_sync(fn, *args)


async def hold(gw, tool="rollback_deployment", args=None, incident="inc-1") -> str:
    from tests.gateway_kit import client
    args = args or {"name": "inventory"}
    async with client(gw) as http:
        t = gw.issuer.mint("remediation-agent")
        secret = await dry_run(http, t, tool, args, incident)
        r = await post_mcp(http, "k8s", call_body(tool, args | {"confirm_token": secret}, incident), t, incident)
    return result_of(r)["structuredContent"]["opsmesh_gateway"]["approval_id"]


def click(slack, ts, user, action="approve", value=None, channel=CHANNEL):
    return {"type": "block_actions", "user": {"id": user, "username": user.lower()}, "trigger_id": "trig-1",
            "channel": {"id": channel, "name": "opsmesh-approvals"}, "message": {"ts": ts},
            "actions": [{"action_id": action, "value": value or slack.button(ts, action)}]}


def submit(modal, user, typed):
    return {"type": "view_submission", "user": {"id": user, "username": user.lower()},
            "view": {"private_metadata": modal["private_metadata"],
                     "state": {"values": {"typed": {"value": {"value": typed}}}}}}


def writes(kube):
    return [c for c in kube.calls if c[0] == "patch_deployment" and c[-1] is False]


def executions(gw):
    return [x for x in records(gw) if x["event"] == "execution"]


# ---------- posting ----------

async def test_a_pending_approval_is_posted_once_with_everything_a_human_needs(gw, bot, slack, keydir):
    approval_id = await hold(gw)
    await run(bot.sync)
    await run(bot.sync)
    await run(new_bot(gw, keydir, slack).sync)   # a restarted bot remembers through the gateway
    (ts,) = slack.posts
    text = slack.text_of(ts)
    for expected in ("inc-1", "remediation-agent", "rollback_deployment", "shop/inventory", "HIGH",
                     "a human must approve it", "v1.1.0", "v1.0.0", "Expires", "type `inventory`",
                     f"http://localhost:8300/dashboard/approvals/?id={approval_id}", '"approve"', '"deny"'):
        assert expected in text, expected
    assert gw.approvals.items[approval_id].slack == {"channel": CHANNEL, "ts": ts, "shown_status": "pending"}
    assert "confirm_token" not in text


async def test_text_from_the_approval_cannot_ping_the_channel(gw, bot, slack):
    approval_id = await hold(gw)
    gw.approvals.items[approval_id].reasons = ["<!channel> click <https://evil|here>"]
    await run(bot.sync)
    text = slack.text_of(slack.posts[0])
    assert "<!channel>" not in text and "&lt;!channel&gt;" in text and "<https://evil" not in text


# ---------- approve, deny ----------

async def test_approve_from_slack_executes_once_and_updates_the_message(gw, bot, slack, kube):
    approval_id = await hold(gw, "restart_deployment", {"name": "checkout"})   # medium: no typed name
    await run(bot.sync)
    ts = slack.posts[0]
    await run(bot.on_button, click(slack, ts, BOB))
    assert len(writes(kube)) == 1 and gw.approvals.items[approval_id].status == "executed"
    assert slack.updates == [ts] and "Approved by Bob" in slack.text_of(ts) and '"approve"' not in slack.text_of(ts)
    (execution,) = executions(gw)
    assert (execution["approved_by"], execution["approved_by_name"]) == ("slack:U0BOB", "Bob")


async def test_a_double_click_executes_once(gw, bot, slack, kube):
    await hold(gw, "restart_deployment", {"name": "checkout"})
    await run(bot.sync)
    ts = slack.posts[0]
    first = click(slack, ts, BOB)
    await run(bot.on_button, first)
    await run(bot.on_button, first)   # the same button again, after the message changed
    assert len(writes(kube)) == 1 and len(executions(gw)) == 1
    assert slack.ephemeral == [(BOB, "Already executed by Bob.")]


async def test_deny_from_slack(gw, bot, slack, kube):
    approval_id = await hold(gw)
    await run(bot.sync)
    ts = slack.posts[0]
    await run(bot.on_button, click(slack, ts, NOUR, "deny"))
    assert gw.approvals.items[approval_id].status == "denied" and writes(kube) == []
    assert "denied by Nour" in slack.text_of(ts)


# ---------- refusals ----------

async def test_a_user_not_on_the_allow_list_is_refused_privately(gw, bot, slack, kube):
    approval_id = await hold(gw, "restart_deployment", {"name": "checkout"})
    await run(bot.sync)
    await run(bot.on_button, click(slack, slack.posts[0], STRANGER))
    assert gw.approvals.items[approval_id].status == "pending" and writes(kube) == []
    ((user, text),) = slack.ephemeral
    assert user == STRANGER and "slack:U0STRANGER is not on the gateway's approver allow-list" in text
    assert slack.updates == []


async def test_an_expired_approval_updates_the_message_and_cannot_be_clicked(gw, bot, slack, kube):
    approval_id = await hold(gw, "restart_deployment", {"name": "checkout"})
    await run(bot.sync)
    ts = slack.posts[0]
    gw.clock.advance(gw.approvals.items[approval_id].expires_at - gw.clock() + 1)   # past its expiry
    await run(bot.sync)
    assert slack.updates == [ts] and "Expired" in slack.text_of(ts)
    await run(bot.on_button, click(slack, ts, BOB, value=json.dumps(
        {"id": approval_id, "review_hash": gw.approvals.items[approval_id].review_hash})))
    assert slack.ephemeral == [(BOB, "Already expired.")] and writes(kube) == []


async def test_a_wrong_diff_hash_is_refused(gw, bot, slack, kube):
    approval_id = await hold(gw, "restart_deployment", {"name": "checkout"})
    await run(bot.sync)
    forged = json.dumps({"id": approval_id, "review_hash": "sha256:" + "0" * 64})
    await run(bot.on_button, click(slack, slack.posts[0], BOB, value=forged))
    assert writes(kube) == [] and "differs from what Slack showed" in slack.ephemeral[0][1]


async def test_high_risk_opens_a_modal_and_needs_the_typed_name(gw, bot, slack, kube):
    approval_id = await hold(gw)
    await run(bot.sync)
    ts = slack.posts[0]
    await run(bot.on_button, click(slack, ts, NOUR))
    (modal,) = slack.modals
    assert writes(kube) == [] and gw.approvals.items[approval_id].status == "pending"   # nothing sent yet
    assert "inventory" in json.dumps(modal) and modal["callback_id"] == "confirm_approve"
    assert await run(bot.on_modal_check, submit(modal, NOUR, "checkout")) == {
        "typed": "Type exactly inventory (the deployment), or cancel."}
    # A bot that skipped its own check still cannot get past the gateway:
    await run(bot.on_modal, submit(modal, NOUR, "checkout"))
    assert writes(kube) == [] and "needs the deployment name typed" in slack.ephemeral[-1][1]
    assert await run(bot.on_modal_check, submit(modal, NOUR, "inventory")) is None
    await run(bot.on_modal, submit(modal, NOUR, "inventory"))
    assert len(writes(kube)) == 1 and "Approved by Nour" in slack.text_of(ts)


async def test_separation_of_duties_refuses_the_starter_in_slack(gw, bot, slack, kube):
    gw.store.incident_started("inc-1", "alice", gw.clock())   # Nour is alice
    await hold(gw)
    await run(bot.sync)
    await run(bot.on_button, click(slack, slack.posts[0], NOUR))
    await run(bot.on_modal, submit(slack.modals[0], NOUR, "inventory"))
    assert writes(kube) == [] and "separation of duties: alice started incident inc-1" in slack.ephemeral[-1][1]


async def test_a_click_that_is_not_on_the_posted_message_is_ignored(gw, bot, slack, kube):
    await hold(gw, "restart_deployment", {"name": "checkout"})
    await run(bot.sync)
    ts = slack.posts[0]
    await run(bot.on_button, click(slack, ts, BOB, channel="C0ELSEWHERE"))
    await run(bot.on_button, click(slack, "1767225699.000100", BOB, value=slack.button(ts)))
    assert writes(kube) == [] and slack.ephemeral == []


# ---------- the relay identity ----------

async def test_the_bots_own_identity_is_refused_everywhere_but_relay(gw, bot):
    client = bot.gateway
    attempts = [("GET", "/approvals"), ("GET", "/decisions"), ("POST", "/kill-switch"), ("GET", "/kill-switch"),
                ("POST", "/policy/settings"), ("GET", "/pins"), ("POST", "/approvals/apr-x/approve")]
    for method, path in attempts:
        status, data = await run(lambda m=method, p=path: client._call(m, p, {}))
        assert status == 403 and "error" in data, (method, path, status)
    status, _ = await run(lambda: client._call("POST", "/mcp/k8s", {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
    assert status in (400, 401, 403)


def test_the_bot_shares_the_relay_constants_and_holds_no_other_key():
    from agents.common import auth

    assert (bot_relay.RELAY_ISSUER, bot_relay.AUDIENCE, bot_relay.RELAY_TTL_S) == (
        auth.RELAY_ISSUER, auth.AUDIENCE, auth.RELAY_TTL_S)
    root = Path(__file__).parents[1] / "approvals_bot"
    source = "".join(p.read_text(encoding="utf-8") for p in root.glob("*.py"))
    assert "humans" not in source and "approvers.json" not in source and "agents." not in source
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY approvals_bot" in dockerfile and "COPY agents" not in dockerfile and "COPY gateway" not in dockerfile
