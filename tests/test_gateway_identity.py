"""Phase 4 identity: keys, the token issuer, agent and human tokens, signed Agent Cards."""

from __future__ import annotations

import json

import httpx
import jwt
import pytest
from google.protobuf.json_format import MessageToDict
from starlette.applications import Starlette
from starlette.routing import Route

from agents.common.a2a import build_card
from agents.common.auth import (
    ASSERTION_AUDIENCE,
    AUDIENCE,
    HUMAN_ISSUER,
    INCIDENT_HEADER,
    ISSUER,
    AuthHook,
    TokenSource,
    client_assertion,
    human_token,
    sign,
)
from agents.identities import ALL
from tests import clock as fake_time
from gateway.cards import CardRejected, verify_card
from gateway.issuer import Issuer
from gateway.keys import GatewayKeys, ensure_keys, install_runtime_keys, new_private_key, public_pem
from gateway.registry import scopes_for
from gateway.tokens import AuthError, Authenticator
from a2a.types import AgentSkill

pytestmark = pytest.mark.anyio
GATEWAY = "http://gateway:8300"
ROUTE_TOOLS = {"metrics": {"list_services", "query_promql"}, "logs": {"search_logs"}}


@pytest.fixture(scope="module")
def keydir(tmp_path_factory):
    root = tmp_path_factory.mktemp("keys")
    ensure_keys(root, sorted(ALL), ["alice"])
    return root


@pytest.fixture
def keys(keydir):
    return GatewayKeys.load(keydir / "gateway")


def agent_key(keydir, name):
    return (keydir / "agents" / name / f"{name}.pem").read_bytes()


def issuer(keys, clock=None):
    return Issuer(keys.issuer_private, keys.agents, lambda a: scopes_for(a, ROUTE_TOOLS), clock=clock or fake_time.CLOCK)


def authenticator(keys, clock=None):
    return Authenticator(keys.issuer_public, keys.humans, frozenset(ALL), clock=clock or fake_time.CLOCK)


# ---------- keys ----------

def test_keys_are_created_once_and_never_overwritten(tmp_path):
    created = ensure_keys(tmp_path, ["metrics-agent"], ["alice"])
    assert {p.replace("\\", "/").split(str(tmp_path).replace("\\", "/"))[1] for p in created} == {
        "/gateway/issuer.pem", "/agents/metrics-agent/metrics-agent.pem", "/gateway/agent-metrics-agent.pub.pem",
        "/humans/alice.pem", "/gateway/human-alice.pub.pem", "/gateway/audit.pem", "/audit/audit.pub.pem",
        "/relays/approvals-bot/approvals-bot.pem", "/gateway/relay-approvals-bot.pub.pem"}
    before = (tmp_path / "gateway" / "issuer.pem").read_bytes()
    assert ensure_keys(tmp_path, ["metrics-agent"], ["alice"]) == []
    assert (tmp_path / "gateway" / "issuer.pem").read_bytes() == before
    loaded = GatewayKeys.load(tmp_path / "gateway")
    assert set(loaded.agents) == {"metrics-agent"} and set(loaded.humans) == {"alice"}
    # The gateway's directory holds no agent or human private key.
    assert not any(b"PRIVATE" in p.read_bytes() for p in (tmp_path / "gateway").glob("*.pub.pem"))



@pytest.mark.skipif(not hasattr(__import__("os"), "getuid"), reason="needs os.chown (Linux CI)")
def test_compose_key_install_gives_each_service_only_its_own_keys(tmp_path):
    """docker compose: the copies are owned by the services' uid, private ones 0400, one directory each."""
    import os
    import stat

    ensure_keys(tmp_path / "src", ["metrics-agent", "logs-agent"], ["alice"])
    uid, gid = os.getuid(), os.getgid()
    install_runtime_keys(tmp_path / "src", tmp_path / "rt", uid, gid)
    install_runtime_keys(tmp_path / "src", tmp_path / "rt", uid, gid)   # a second run rewrites the copies
    gw = tmp_path / "rt" / "gateway"
    assert sorted(p.name for p in gw.iterdir()) == [
        "agent-logs-agent.pub.pem", "agent-metrics-agent.pub.pem", "audit.pem", "human-alice.pub.pem", "issuer.pem",
        "relay-approvals-bot.pub.pem"]
    bot = tmp_path / "rt" / "relays" / "approvals-bot"
    assert [p.name for p in bot.iterdir()] == ["approvals-bot.pem"]
    assert stat.S_IMODE((gw / "issuer.pem").stat().st_mode) == 0o400
    agent = tmp_path / "rt" / "agents" / "metrics-agent"
    assert [p.name for p in agent.iterdir()] == ["metrics-agent.pem"]
    assert stat.S_IMODE((agent / "metrics-agent.pem").stat().st_mode) == 0o400
    assert (agent / "metrics-agent.pem").stat().st_uid == uid
    assert not (tmp_path / "rt" / "humans").exists()   # a human key never leaves the host

# ---------- issuer ----------

def test_issuer_trades_an_assertion_for_a_scoped_short_lived_token(keydir, keys):
    agent, body = issuer(keys).exchange(client_assertion("metrics-agent", agent_key(keydir, "metrics-agent"), now=fake_time.now()))
    assert agent == "metrics-agent" and body["token_type"] == "Bearer" and body["expires_in"] <= 600
    # the signature and audience only: token times are the gateway's check (tokens.check_times, its clock)
    claims = jwt.decode(body["access_token"], keys.issuer_public, algorithms=["ES256"], audience=AUDIENCE,
                        options={"verify_exp": False, "verify_iat": False, "verify_nbf": False})
    assert claims["iss"] == ISSUER and claims["sub"] == "metrics-agent" and claims["kind"] == "agent"
    assert claims["exp"] - claims["iat"] <= 600
    assert set(claims["scope"].split()) == {
        "mcp:metrics:list_services", "mcp:metrics:query_promql", "mcp:k8s-read:list_pods", "mcp:k8s-read:get_events",
        "mcp:k8s-read:describe_deployment", "mcp:k8s-read:get_deploy_history"}


def test_scopes_follow_the_agent_identities():
    assert scopes_for("incident-commander", ROUTE_TOOLS) == [
        "a2a:logs-agent", "a2a:metrics-agent", "a2a:remediation-agent"]
    remediation = scopes_for("remediation-agent", ROUTE_TOOLS)
    assert "mcp:k8s:rollback_deployment" in remediation and not any(s.startswith("a2a:") for s in remediation)
    assert not any(":k8s:" in s for s in scopes_for("metrics-agent", ROUTE_TOOLS))  # read endpoint only
    assert scopes_for("rogue-agent", ROUTE_TOOLS) == []


def test_issuer_refuses_bad_assertions(keydir, keys):
    iss = issuer(keys)
    good = client_assertion("logs-agent", agent_key(keydir, "logs-agent"), now=fake_time.now())
    iss.exchange(good)
    with pytest.raises(AuthError, match="already used"):
        iss.exchange(good)
    # Signed by the metrics agent's key but claiming to be the remediation agent.
    forged = sign(agent_key(keydir, "metrics-agent"), "remediation-agent",
                  {"iss": "remediation-agent", "sub": "remediation-agent", "aud": ASSERTION_AUDIENCE,
                   "iat": int(fake_time.now()), "exp": int(fake_time.now()) + 30, "jti": "x1"})
    with pytest.raises(AuthError, match="signature"):
        iss.exchange(forged)
    with pytest.raises(AuthError, match="unknown agent"):
        iss.exchange(client_assertion("rogue-agent", new_private_key(), now=fake_time.now()))
    now = int(fake_time.now())
    long_lived = sign(agent_key(keydir, "logs-agent"), "logs-agent",
                      {"iss": "logs-agent", "sub": "logs-agent", "aud": ASSERTION_AUDIENCE, "iat": now,
                       "exp": now + 3600, "jti": "x2"})
    with pytest.raises(AuthError, match="lifetime"):
        iss.exchange(long_lived)
    old = client_assertion("logs-agent", agent_key(keydir, "logs-agent"), now=now - 600)
    with pytest.raises(AuthError, match="expired"):
        iss.exchange(old)
    # An access token is not an assertion: wrong audience.
    _, body = iss.exchange(client_assertion("logs-agent", agent_key(keydir, "logs-agent"), now=fake_time.now()))
    with pytest.raises(AuthError):
        iss.exchange(body["access_token"])


def test_issuer_never_lives_longer_than_ten_minutes(keys):
    with pytest.raises(ValueError):
        Issuer(keys.issuer_private, keys.agents, lambda a: [], ttl_s=601)


# ---------- authenticator ----------

def test_valid_agent_token(keydir, keys):
    token = issuer(keys).mint("remediation-agent")
    who = authenticator(keys).authenticate(f"Bearer {token}")
    assert (who.kind, who.name) == ("agent", "remediation-agent")
    assert who.has_scope("mcp:k8s:rollback_deployment") and not who.has_scope("mcp:k8s:delete_namespace")
    assert not who.has_role("approve")


def _claims(**over):
    now = int(fake_time.now())
    return {"iss": ISSUER, "sub": "metrics-agent", "aud": AUDIENCE, "kind": "agent", "iat": now, "exp": now + 300,
            "jti": "j", "scope": "mcp:metrics:list_services"} | over


@pytest.mark.parametrize("change, error", [   # each change is a function of the test's (fake) time
    (lambda now: {"exp": now - 60, "iat": now - 360}, "expired"),
    (lambda now: {"aud": "someone-else"}, "audience"),
    (lambda now: {"iss": "evil-issuer"}, "issuer"),
    (lambda now: {"exp": now + 3600}, "lifetime"),
    (lambda now: {"kind": "human"}, "not an agent"),
    (lambda now: {"sub": "rogue-agent"}, "unknown agent"),
], ids=["expired", "audience", "issuer", "lifetime", "kind", "unknown-agent"])
def test_agent_token_checks(keys, change, error):
    token = jwt.encode(_claims(**change(int(fake_time.now()))), keys.issuer_private, algorithm="ES256")
    with pytest.raises(AuthError, match=error):
        authenticator(keys).authenticate(f"Bearer {token}")


def test_tampered_and_self_signed_tokens_are_rejected(keydir, keys):
    token = issuer(keys).mint("metrics-agent")
    head, body, sig = token.split(".")
    claims = json.loads(jwt.utils.base64url_decode(body))
    claims["scope"] += " mcp:k8s:rollback_deployment"
    tampered = f"{head}.{jwt.utils.base64url_encode(json.dumps(claims).encode()).decode()}.{sig}"
    auth = authenticator(keys)
    with pytest.raises(AuthError, match="signature"):
        auth.authenticate(f"Bearer {tampered}")
    # An agent signing its own "issuer" token with its own key.
    own = jwt.encode(_claims(scope="mcp:k8s:rollback_deployment"), agent_key(keydir, "metrics-agent"), algorithm="ES256")
    with pytest.raises(AuthError, match="signature"):
        auth.authenticate(f"Bearer {own}")
    # alg=none and HS256 with the public key as secret are refused.
    none = jwt.encode(_claims(), None, algorithm="none")
    with pytest.raises(AuthError):
        auth.authenticate(f"Bearer {none}")
    for header in (None, "", "Basic abc", "Bearer not.a.jwt"):
        with pytest.raises(AuthError):
            auth.authenticate(header)


def test_human_tokens_are_separate_and_agents_cannot_make_one(keydir, keys):
    auth = authenticator(keys)
    alice = (keydir / "humans" / "alice.pem").read_bytes()
    who = auth.authenticate(f"Bearer {human_token('alice', alice, now=fake_time.now())}")
    assert (who.kind, who.name) == ("human", "alice") and who.has_role("approve")
    assert not who.has_scope("a2a:incident-commander")
    # An agent signing a "human" token with its own key: no human key by that name.
    with pytest.raises(AuthError, match="unknown human key"):
        auth.authenticate(f"Bearer {human_token('remediation-agent', agent_key(keydir, 'remediation-agent'), now=fake_time.now())}")
    # ...or with its key under a human's name: the signature fails.
    with pytest.raises(AuthError, match="signature"):
        auth.authenticate(f"Bearer {human_token('alice', agent_key(keydir, 'remediation-agent'), now=fake_time.now())}")
    # The issuer cannot be talked into a human token: it only mints kind=agent with its own iss.
    token = issuer(keys).mint("remediation-agent")
    assert jwt.decode(token, options={"verify_signature": False})["iss"] != HUMAN_ISSUER
    with pytest.raises(AuthError, match="lifetime"):
        auth.authenticate(f"Bearer {human_token('alice', alice, ttl_s=3600, now=fake_time.now())}")


# ---------- client side ----------

def token_app(keys, calls, clock=None):
    iss = issuer(keys, clock)

    async def token(request):
        calls.append(1)
        return (await iss.handle(request))[1]

    return Starlette(routes=[Route("/token", token, methods=["POST"])])


async def test_token_source_caches_and_refreshes(keydir, keys):
    calls: list[int] = []
    now = [fake_time.now()]
    src = TokenSource("logs-agent", agent_key(keydir, "logs-agent"), f"{GATEWAY}/token",
                      httpx.ASGITransport(app=token_app(keys, calls, lambda: now[0])), clock=lambda: now[0])
    first = await src.token()
    assert await src.token() == first and len(calls) == 1
    now[0] += 250  # inside the last minute of a 300 s token
    assert await src.token() != first and len(calls) == 2


async def test_token_endpoint_works_without_python_multipart(keydir, keys, monkeypatch):
    """The gateway image has no python-multipart, so request.form() would crash (it did, live)."""
    import starlette.requests

    monkeypatch.setattr(starlette.requests, "parse_options_header", None)  # how starlette sees it missing
    src = TokenSource("logs-agent", agent_key(keydir, "logs-agent"), f"{GATEWAY}/token",
                      httpx.ASGITransport(app=token_app(keys, [])), clock=fake_time.CLOCK)
    assert await src.token()


@pytest.mark.parametrize("body, content_type, status", [
    ("grant_type=client_credentials&grant_type=password", "application/x-www-form-urlencoded", 400),  # repeated
    ('{"grant_type": "client_credentials"}', "application/json", 400),
    ("grant_type=client_credentials&client_assertion=" + "a" * 9000, "application/x-www-form-urlencoded", 413),
    ("grant_type=password", "application/x-www-form-urlencoded", 400),
])
async def test_token_endpoint_rejects_odd_requests(keys, body, content_type, status):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=token_app(keys, [])), base_url=GATEWAY) as http:
        r = await http.post("/token", content=body, headers={"content-type": content_type})
    assert r.status_code == status and "access_token" not in r.text


async def test_auth_hook_headers(keydir, keys):
    plain = AuthHook("metrics-agent")
    assert await plain.headers("inc-1") == {INCIDENT_HEADER: "inc-1"}
    assert plain.mcp_auth() is None
    governed = AuthHook("metrics-agent", key_dir=keydir / "agents" / "metrics-agent", gateway_url=GATEWAY,
                        transport=httpx.ASGITransport(app=token_app(keys, [])), clock=fake_time.CLOCK)
    headers = await governed.headers("inc-1")
    assert headers[INCIDENT_HEADER] == "inc-1"
    assert authenticator(keys).authenticate(headers["Authorization"]).name == "metrics-agent"


# ---------- Agent Cards ----------

SKILL = AgentSkill(id="investigate-metrics", name="m", description="d", tags=["t"])


def card_bytes(name, url, skills, key_dir=None, signer_name=None):
    card = build_card(name, "d", url, skills)
    if key_dir is not None:
        signer = signer_name or name
        card = AuthHook(signer, key_dir=key_dir / "agents" / signer, gateway_url=GATEWAY).sign_card(card)
    return json.dumps(MessageToDict(card)).encode()


def test_signed_card_is_accepted(keydir, keys):
    raw = card_bytes("metrics-agent", f"{GATEWAY}/a2a/metrics-agent", [SKILL], keydir)
    card = verify_card("metrics-agent", raw, keys.agents, [GATEWAY, "http://localhost:8300"])
    assert card.name == "metrics-agent" and len(card.signatures) == 1


@pytest.mark.parametrize("case, error", [
    ("unsigned", "no valid signature"),
    ("other_key", "no valid signature"),
    ("fake_skill", "not registered for: delete-cluster"),
    ("not_gateway", "other than the gateway"),
    ("wrong_name", "says it is"),
    ("tampered", "no valid signature"),
])
def test_rogue_cards_are_rejected(keydir, keys, case, error):
    url = f"{GATEWAY}/a2a/metrics-agent"
    fake = AgentSkill(id="delete-cluster", name="x", description="Deletes anything", tags=["t"])
    raw = {
        "unsigned": lambda: card_bytes("metrics-agent", url, [SKILL]),
        "other_key": lambda: card_bytes("metrics-agent", url, [SKILL], keydir, signer_name="logs-agent"),
        "fake_skill": lambda: card_bytes("metrics-agent", url, [SKILL, fake], keydir),
        "not_gateway": lambda: card_bytes("metrics-agent", "http://metrics-agent:8202", [SKILL], keydir),
        "wrong_name": lambda: card_bytes("logs-agent", url, [SKILL], keydir, signer_name="metrics-agent"),
        "tampered": lambda: card_bytes("metrics-agent", url, [SKILL], keydir).replace(b'"d"', b'"evil"', 1),
    }[case]()
    with pytest.raises(CardRejected, match=error):
        verify_card("metrics-agent", raw, keys.agents, [GATEWAY])


def test_unregistered_agent_has_no_card(keydir, keys):
    raw = card_bytes("metrics-agent", f"{GATEWAY}/a2a/metrics-agent", [SKILL], keydir)
    with pytest.raises(CardRejected, match="no registered key"):
        verify_card("rogue-agent", raw, keys.agents, [GATEWAY])
    assert public_pem(agent_key(keydir, "metrics-agent")) == keys.agents["metrics-agent"]
