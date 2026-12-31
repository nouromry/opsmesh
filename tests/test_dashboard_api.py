"""The read-only dashboard API (gateway/dashboard.py): a viewer token reads /api/* and nothing else; the
commander's report is kept for the dashboard; the static export is served with a strict CSP."""

from __future__ import annotations

import base64
import hashlib
import json
from contextlib import AsyncExitStack

import jwt
import pytest

from agents.common.a2a import AgentOutput
from agents.common.auth import VIEWER_TTL_S, human_token, viewer_token
from agents.common.schema import RootCauseReport
from gateway.dashboard import build_csp, incident_outcome
from gateway.policy import Decision
from tests import clock as fake_time
from tests.fake_kube import FakeKube, bad_deploy
from tests.gateway_kit import (
    StubPolicy,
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
    signed_agent,
    upstreams,
)

pytestmark = pytest.mark.anyio
API = ["/api/overview", "/api/incidents", "/api/decisions", "/api/approvals", "/api/audit", "/api/alerts"]


def report(incident="inc-1", **changes) -> dict:
    return RootCauseReport(
        incident_id=incident, summary="Inventory v1.1.0 fails half its requests.", root_cause_service="inventory",
        root_cause="The v1.1.0 release of inventory returns 500s.", confidence=0.9, evidence=[], impacted_services=[],
        timeline=[], open_questions=[], recommended_actions=[],
        stats={"model": "gemini/test", "llm_calls": 7, "tool_calls": 9, "tokens": 12000, "duration_s": 41.5},
    ).model_dump(mode="json") | changes


def hold_writes(i):
    """Stand-in policy: reads allowed, an apply (a write with a confirm token) needs a human."""
    if i.get("has_confirm_token"):
        return Decision("require_approval", ["writes need a human"], "high")
    return Decision("allow", ["stub allows"])


@pytest.fixture(scope="module")
def keydir(tmp_path_factory):
    root = tmp_path_factory.mktemp("keys")
    make_keys(root)
    return root


@pytest.fixture
def answer():
    """What the test commander answers: a report dict, or an exception."""
    return {"data": report()}


@pytest.fixture
async def router(keydir, answer):
    kube = FakeKube.shop()
    bad_deploy(kube)

    async def commander(payload, _text):
        if isinstance(answer["data"], Exception):
            raise answer["data"]
        return AgentOutput("root-cause-report", answer["data"], "# report")

    extra = {"incident-commander:8201": signed_agent(keydir, "incident-commander", ["investigate-incident"],
                                                     handler=commander)}
    async with AsyncExitStack() as stack:
        yield await upstreams(stack, keydir, kube, extra)


@pytest.fixture
def gw(tmp_path, keydir, router):
    g = make_gateway(tmp_path, make_keys(keydir), StubPolicy(hold_writes), router)
    return g


def pem(keydir, name="alice") -> bytes:
    return (keydir / "humans" / f"{name}.pem").read_bytes()


def viewer(keydir, name="alice", **kw) -> dict:
    return {"authorization": f"Bearer {viewer_token(name, pem(keydir, name), **({'now': fake_time.now()} | kw))}"}


def human(keydir, name="alice") -> dict:
    return {"authorization": f"Bearer {human_token(name, pem(keydir, name), now=fake_time.now())}"}


async def investigate(http, keydir, incident="inc-1", who="alice"):
    """A human asks the commander, through the gateway, as investigate.py does."""
    token = human_token(who, pem(keydir, who), now=fake_time.now())
    r = await post_a2a(http, "incident-commander", a2a_body({"alert": "x"}, incident), token, incident)
    assert r.status_code == 200, r.text
    return r


async def hold(http, gw, incident="inc-1", with_secret=False):
    agent = gw.issuer.mint("remediation-agent")
    args = {"name": "inventory"}
    secret = await dry_run(http, agent, "rollback_deployment", args, incident)
    r = await post_mcp(http, "k8s", call_body("rollback_deployment", args | {"confirm_token": secret}, incident), agent,
                       incident)
    approval_id = result_of(r)["structuredContent"]["opsmesh_gateway"]["approval_id"]
    return (approval_id, secret) if with_secret else approval_id


# ---------- the viewer token reads, and only reads ----------

async def test_a_viewer_token_reads_every_api_endpoint_and_nothing_is_cached(gw, keydir):
    async with client(gw) as http:
        answers = [await http.get(path, headers=viewer(keydir)) for path in API]
    assert [r.status_code for r in answers] == [200] * len(API)
    assert all(r.headers["cache-control"] == "no-store" for r in answers)


async def test_a_viewer_token_can_do_nothing_else(gw, keydir):
    v = viewer(keydir)
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        tries = {
            "approve": await http.post(f"/approvals/{approval_id}/approve", json={"args_hash": "x"}, headers=v),
            "deny": await http.post(f"/approvals/{approval_id}/deny", json={}, headers=v),
            "list approvals (CLI)": await http.get("/approvals", headers=v),
            "kill switch read": await http.get("/kill-switch", headers=v),
            "kill switch": await http.post("/kill-switch", json={"mode": "off"}, headers=v),
            "solo mode": await http.post("/policy/settings", json={"separation_of_duties": False}, headers=v),
            "decisions (CLI)": await http.get("/decisions", headers=v),
            "pins": await http.get("/pins", headers=v),
            "repin": await http.post("/pins/metrics", headers=v),
            "relay list": await http.get("/relay/approvals", headers=v),
            "relay decide": await http.post(f"/relay/approvals/{approval_id}/decision", json={}, headers=v),
            "investigate": await post_a2a(http, "incident-commander", a2a_body({}), v["authorization"][7:]),
            "MCP tool": await post_mcp(http, "metrics", call_body("list_services"), v["authorization"][7:]),
        }
    for what, r in tries.items():
        if what == "MCP tool":   # MCP answers a denied tool call with a tool error, not an HTTP error
            assert result_of(r)["isError"] is True and "no scope" in r.text, r.text
            continue
        assert r.status_code in (401, 403), (what, r.status_code, r.text)
    assert gw.approvals.items[approval_id].status == "pending" and gw.kill.mode() == "off"
    assert gw.policy_settings() == {}


async def test_the_viewer_token_lasts_eight_hours_at_most(gw, keydir):
    token = viewer_token("alice", pem(keydir), ttl_s=10 * 24 * 3600, now=gw.clock())
    claims = jwt.decode(token, options={"verify_signature": False})
    assert claims["exp"] - claims["iat"] == VIEWER_TTL_S == 8 * 3600 and claims["kind"] == "viewer"
    from agents.common.auth import sign
    now = int(gw.clock())
    too_long = sign(pem(keydir), "alice", {"iss": claims["iss"], "sub": "alice", "aud": claims["aud"], "kind": "viewer",
                                           "iat": now, "exp": now + VIEWER_TTL_S + 60, "jti": "x"})
    async with client(gw) as http:
        r = await http.get("/api/overview", headers={"authorization": f"Bearer {too_long}"})
    assert r.status_code == 401 and "lifetime" in r.json()["error"]


async def test_agents_relays_and_strangers_cannot_read_the_dashboard_and_are_logged(gw, keydir):
    pem_relay = (keydir / "relays" / "approvals-bot" / "approvals-bot.pem").read_bytes()
    from approvals_bot.relay import RelayClient
    relay = RelayClient("http://gateway:8300", "approvals-bot", pem_relay, clock=gw.clock).token()
    async with client(gw) as http:
        agent = await http.get("/api/incidents", headers={"authorization": f"Bearer {gw.issuer.mint('incident-commander')}"})
        bot = await http.get("/api/approvals", headers={"authorization": f"Bearer {relay}"})
        nobody = await http.get("/api/audit")
        person = await http.get("/api/overview", headers=human(keydir))   # a full human token may read too
    assert (agent.status_code, bot.status_code, nobody.status_code, person.status_code) == (403, 403, 401, 200)
    refused = [r for r in records(gw) if r["event"] == "dashboard"]
    assert [(r["route"], r["status"]) for r in refused] == [("/api/incidents", 403), ("/api/approvals", 403),
                                                            ("/api/audit", 401)]


# ---------- what the dashboard shows ----------

async def test_the_commanders_report_is_kept_and_listed_with_its_cost(gw, keydir):
    async with client(gw) as http:
        await investigate(http, keydir)
        listed = (await http.get("/api/incidents", headers=viewer(keydir))).json()["incidents"]
        detail = (await http.get("/api/incidents/inc-1", headers=viewer(keydir))).json()
    (row,) = listed
    assert (row["id"], row["status"], row["started_by"]) == ("inc-1", "reported", "alice")
    assert (row["root_cause_service"], row["model"], row["llm_calls"], row["duration_s"]) == (
        "inventory", "gemini/test", 7, 41.5)
    assert detail["report"]["summary"].startswith("Inventory") and "not verified" in detail["report_source"]
    assert [(d["event"], d["agent"], d["decision"]) for d in detail["decisions"]] == [("a2a", "alice", "allow")]


@pytest.mark.parametrize("bad", [
    pytest.param(report("inc-other"), id="another incident's report"),
    pytest.param({"summary": "no schema"}, id="not a report"),
])
async def test_an_unreadable_or_foreign_answer_is_not_kept(gw, keydir, answer, bad):
    answer["data"] = bad
    async with client(gw) as http:
        await investigate(http, keydir)
        (row,) = (await http.get("/api/incidents", headers=viewer(keydir))).json()["incidents"]
    assert row["status"] == "investigating" and row["root_cause"] is None and gw.store.report("inc-1") is None


async def test_a_failed_investigation_shows_its_error_code(gw, keydir, answer):
    from agents.common.errors import RATE_LIMITED, AgentError
    answer["data"] = AgentError(RATE_LIMITED, "LLM rate limit reached", llm_calls=3)
    async with client(gw) as http:
        await investigate(http, keydir)
        (row,) = (await http.get("/api/incidents", headers=viewer(keydir))).json()["incidents"]
    assert (row["status"], row["error"]) == ("failed", RATE_LIMITED)


def test_incident_outcome_rejects_oversized_answers():
    assert incident_outcome(b"{" + b" " * (600 * 1024) + b"}", "inc-1") is None


async def test_an_incident_shows_its_approval_with_the_full_diff_and_its_trace(gw, keydir):
    async with client(gw) as http:
        await investigate(http, keydir)
        approval_id, secret = await hold(http, gw, with_secret=True)
        (row,) = (await http.get("/api/incidents", headers=viewer(keydir))).json()["incidents"]
        detail = (await http.get("/api/incidents/inc-1", headers=viewer(keydir))).json()
        one = (await http.get(f"/api/approvals/{approval_id}", headers=viewer(keydir))).json()
        missing = await http.get("/api/incidents/inc-nope", headers=viewer(keydir))
    assert row["status"] == "awaiting approval" and row["approvals"][0]["id"] == approval_id
    (approval,) = detail["approvals"]
    assert {"field": "version", "before": "v1.1.0", "after": "v1.0.0"} in approval["diff"] and approval == one
    assert secret not in json.dumps(detail) and missing.status_code == 404   # the log keeps only a fingerprint


async def test_the_decision_explorer_filters_and_lists_newest_first(gw, keydir):
    async with client(gw) as http:
        await post_mcp(http, "metrics", call_body("list_services"), gw.issuer.mint("metrics-agent"))
        await post_mcp(http, "k8s", call_body("rollback_deployment", {"name": "inventory"}), gw.issuer.mint("metrics-agent"))
        everything = (await http.get("/api/decisions", headers=viewer(keydir))).json()
        denied = (await http.get("/api/decisions?decision=deny&agent=metrics-agent", headers=viewer(keydir))).json()
        one = (await http.get("/api/decisions?limit=1", headers=viewer(keydir))).json()
    seqs = [d["seq"] for d in everything["decisions"]]
    assert seqs == sorted(seqs, reverse=True) and everything["total"] == len(seqs)
    assert {"metrics-agent"} <= set(everything["facets"]["agent"]) and "deny" in everything["facets"]["decision"]
    assert [d["tool"] for d in denied["decisions"]] == ["rollback_deployment"]
    assert denied["filters"] == {"agent": "metrics-agent", "decision": "deny"} and len(one["decisions"]) == 1


async def test_the_audit_status_notices_a_tampered_line(gw, keydir):
    async with client(gw) as http:
        await post_mcp(http, "metrics", call_body("list_services"), gw.issuer.mint("metrics-agent"))
        gw.log.checkpoint()
        good = (await http.get("/api/audit", headers=viewer(keydir))).json()
        path = gw.log.path
        lines = path.read_text(encoding="utf-8").splitlines()
        lines[-1] = lines[-1].replace('"decision":"allow"', '"decision":"deny"')
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        bad = (await http.get("/api/audit", headers=viewer(keydir))).json()
    assert good["ok"] is True and good["verified_seq"] == good["last_seq"] and good["last_checkpoint"]["seq"]
    assert bad["ok"] is False and bad["problems"][0]["kind"] == "edited"


async def test_alerts_include_unknown_approvals_and_the_overview_counts_them(gw, keydir):
    async with client(gw) as http:
        approval_id = await hold(http, gw)
        a = gw.approvals.items[approval_id]
        gw.approvals.finish(a, "unknown", "lost while executing")
        gw.alert("relay_rate_limit", "relay rate limit: 5 relayed approvals in the last hour", approval_id=approval_id)
        alerts = (await http.get("/api/alerts", headers=viewer(keydir))).json()["alerts"]
        overview = (await http.get("/api/overview", headers=viewer(keydir))).json()
    assert {x["kind"] for x in alerts} >= {"approval_unknown", "relay_rate_limit"}
    assert overview["alerts"] == len(alerts) and overview["pending_approvals"] == 0
    assert overview["kill_switch"]["mode"] == "off" and overview["separation_of_duties"]["enabled"] is True
    assert overview["trace_ui_url"] == "http://localhost:16686"


# ---------- the static export ----------

PAGE = b"""<!DOCTYPE html><html><head><script src="/dashboard/_next/app.js"></script>
<script>self.__next_f.push([1,"page data"])</script></head><body>ok</body></html>"""


@pytest.fixture
def built(tmp_path):
    root = tmp_path / "out"
    (root / "approvals").mkdir(parents=True)
    (root / "index.html").write_bytes(PAGE)
    (root / "approvals" / "index.html").write_bytes(PAGE.replace(b"ok", b"approvals"))
    return root


async def test_the_static_export_is_served_with_a_strict_csp(tmp_path, keydir, router, built):
    gw = make_gateway(tmp_path, make_keys(keydir), StubPolicy(), router)
    gw.s.dashboard_dir = built
    async with client(gw) as http:
        page = await http.get("/dashboard/approvals/?id=apr-1")
        bare = await http.get("/dashboard", follow_redirects=False)
    assert page.status_code == 200 and b"approvals" in page.content   # static files hold no data: no token needed
    csp = page.headers["content-security-policy"]
    inline = base64.b64encode(hashlib.sha256(b'self.__next_f.push([1,"page data"])').digest()).decode()
    assert f"script-src 'self' 'sha256-{inline}'" in csp and "unsafe-inline" not in csp and "unsafe-eval" not in csp
    assert "default-src 'none'" in csp and "connect-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert page.headers["x-content-type-options"] == "nosniff" and page.headers["referrer-policy"] == "no-referrer"
    assert bare.status_code == 308 and bare.headers["location"] == "/dashboard/"


async def test_without_a_build_there_is_no_dashboard_but_the_api_works(tmp_path, keydir, router):
    gw = make_gateway(tmp_path, make_keys(keydir), StubPolicy(), router)
    gw.s.dashboard_dir = tmp_path / "missing"
    async with client(gw) as http:
        page = await http.get("/dashboard/")
        api = await http.get("/api/overview", headers=viewer(keydir))
    assert page.status_code == 404 and api.status_code == 200


def test_build_csp_ignores_external_scripts(built):
    assert build_csp(built).count("sha256-") == 1


# ---------- scripts/dashboard.py ----------

def test_the_dashboard_link_carries_the_token_in_the_fragment_only(keydir, monkeypatch, capsys):
    from scripts import dashboard
    monkeypatch.setenv("OPSMESH_HUMAN", "alice")
    monkeypatch.setenv("OPSMESH_KEYS", str(keydir))
    assert dashboard.main(["--hours", "1", "--page", "approvals/?id=apr-1"]) == 0
    link = capsys.readouterr().out.split()[-1]
    url, token = link.split("#token=")
    assert url == "http://localhost:8300/dashboard/approvals/?id=apr-1" and "token" not in url
    claims = jwt.decode(token, options={"verify_signature": False})
    assert (claims["kind"], claims["sub"], claims["exp"] - claims["iat"]) == ("viewer", "alice", 3600)
    with pytest.raises(SystemExit):
        dashboard.main(["--hours", "9"])
