"""Shared helpers for gateway tests: keys, an in-process gateway, upstream servers, request builders."""

from __future__ import annotations

import io
import json
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import httpx

from a2a.types import AgentSkill
from agents.common.a2a import AgentOutput, build_app, build_card
from agents.common.auth import INCIDENT_HEADER, INCIDENT_META, AuthHook, human_token
from agents.identities import ALL
from gateway.app import MCP_PROTOCOL_VERSION, PROTOCOL_VERSION_META, Gateway
from gateway.config import Settings
from gateway.keys import GatewayKeys, ensure_keys
from gateway.pins import PinStore
from gateway.policy import Decision
from mcp_servers.k8s.confirm import ConfirmSigner
from mcp_servers.k8s.server import build_server as build_k8s
from mcp_servers.metrics.server import build_server as build_metrics
from tests import clock as fake_time
from tests.fake_kube import NOW, FakeKube
from tests.test_mcp_servers import FakeProm

GATEWAY = "http://gateway:8300"
PINS = Path(__file__).resolve().parents[1] / "gateway" / "pins.json"
ROUTE_TOOLS = {route: sorted(tools) for route, tools in PinStore.load(PINS).route_tools().items()}


def make_keys(root: Path) -> GatewayKeys:
    ensure_keys(root, sorted(ALL), ["alice", "bob"])
    return GatewayKeys.load(root / "gateway")


def real_pins(data_dir: Path | None = None) -> PinStore:
    return PinStore.load(PINS, data_dir)


class StubPolicy:
    """Answers with `rule(input)` (default: allow) and remembers every input."""

    def __init__(self, rule=None):
        self.rule = rule or (lambda i: Decision("allow", ["stub allows"]))
        self.inputs: list[dict[str, Any]] = []

    async def decide(self, input: dict[str, Any]) -> Decision:
        self.inputs.append(input)
        return self.rule(input)

    async def set_data(self, path: str, value: Any) -> bool:
        self.data = {path: value}
        return True


class HostRouter(httpx.AsyncBaseTransport):
    """Upstream transport for the gateway: routes by host:port to in-process ASGI apps."""

    def __init__(self, apps: dict[str, Any]):
        self.apps = {host: httpx.ASGITransport(app=app) for host, app in apps.items()}
        self.seen: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.seen.append(request)
        transport = self.apps.get(f"{request.url.host}:{request.url.port}")
        if transport is None:
            raise httpx.ConnectError(f"no upstream {request.url.host}:{request.url.port}")
        await request.aread()
        return await transport.handle_async_request(request)


def mcp_app(server):
    return server.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")


async def start(stack: AsyncExitStack, app) -> Any:
    await stack.enter_async_context(app.router.lifespan_context(app))
    return app


def signed_agent(keydir: Path, name: str, skills: list[str], url: str | None = None, handler=None):
    """A minimal A2A agent whose card is signed with its own key."""
    async def echo(payload: dict, _text: str) -> AgentOutput:
        return AgentOutput("echo", {"agent": name, "got": payload})

    hook = AuthHook(name, key_dir=keydir / "agents" / name, gateway_url=GATEWAY, clock=lambda: fake_time.now())
    card = build_card(name, f"{name} for tests", url or f"{GATEWAY}/a2a/{name}",
                      [AgentSkill(id=s, name=s, description=s, tags=["t"]) for s in skills])
    return build_app(card, handler or echo, auth=hook)


async def upstreams(stack: AsyncExitStack, keydir: Path, kube: FakeKube | None = None, extra: dict | None = None):
    kube = kube or FakeKube.shop()
    signer = ConfirmSigner(b"k" * 32, clock=lambda: fake_time.now())
    apps = {
        "metrics-mcp:8101": await start(stack, mcp_app(build_metrics(FakeProm()))),
        "k8s-mcp:8103": await start(stack, mcp_app(build_k8s(kube, None, read_only=True, clock=lambda: NOW))),
        "k8s-mcp:8104": await start(stack, mcp_app(build_k8s(kube, signer, clock=lambda: NOW))),
        "metrics-agent:8202": signed_agent(keydir, "metrics-agent", ["investigate-metrics"]),
        "logs-agent:8203": signed_agent(keydir, "logs-agent", ["investigate-logs"]),
        "incident-commander:8201": signed_agent(keydir, "incident-commander", ["investigate-incident"]),
    } | (extra or {})
    return HostRouter(apps)


def make_gateway(tmp: Path, keys: GatewayKeys, policy, router: HostRouter | None = None, mode: str = "enforce",
                 kill_file: Path | None = None, clock=None, pins: PinStore | None = None) -> Gateway:
    settings = Settings(mode=mode, key_dir=tmp, data_dir=tmp / "data", policy_dir=tmp / "no-policies",
                        public_urls=[GATEWAY, "http://localhost:8300"], kill_switch_file=kill_file)
    return Gateway(settings, keys, policy, router, pins=pins or real_pins(settings.data_dir), log_stream=io.StringIO(),
                   clock=clock or fake_time.CLOCK)   # the test's fake clock (tests/clock.py) unless it brings one


def client(gateway: Gateway) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=gateway.app()), base_url=GATEWAY)


def mcp_body(method: str, params: dict | None = None, incident: str | None = "inc-1", request_id: Any = 1) -> dict:
    params = dict(params or {})
    meta = {PROTOCOL_VERSION_META: MCP_PROTOCOL_VERSION, "io.modelcontextprotocol/clientCapabilities": {}}
    if incident:
        meta[INCIDENT_META] = incident
    params["_meta"] = meta
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}


def call_body(tool: str, args: dict | None = None, incident: str | None = "inc-1") -> dict:
    return mcp_body("tools/call", {"name": tool, "arguments": args or {}}, incident)


def mcp_headers(body: dict, token: str | None, incident: str | None = "inc-1", **override: str) -> dict:
    headers = {"content-type": "application/json", "accept": "application/json, text/event-stream",
               "mcp-protocol-version": MCP_PROTOCOL_VERSION, "mcp-method": body["method"]}
    if body["method"] == "tools/call":
        headers["mcp-name"] = body["params"]["name"]
    if token:
        headers["authorization"] = f"Bearer {token}"
    if incident:
        headers[INCIDENT_HEADER] = incident
    headers.update({k.replace("_", "-"): v for k, v in override.items()})
    return {k: v for k, v in headers.items() if v is not None}


async def post_mcp(http: httpx.AsyncClient, route: str, body: dict, token: str | None, incident: str | None = "inc-1",
                   **override: str) -> httpx.Response:
    return await http.post(f"/mcp/{route}", content=json.dumps(body), headers=mcp_headers(body, token, incident, **override))


async def dry_run(http: httpx.AsyncClient, token: str, tool: str, args: dict, incident: str = "inc-1") -> str:
    """Runs a write as a dry-run through the gateway and returns its confirm_token."""
    r = await post_mcp(http, "k8s", call_body(tool, args, incident), token, incident)
    out = result_of(r)
    assert out.get("isError") is False, out
    return out["structuredContent"]["confirm_token"]


def a2a_body(payload: dict, incident: str | None = "inc-1", method: str = "SendMessage") -> dict:
    message = {"messageId": "m1", "role": "ROLE_USER", "parts": [{"data": payload, "mediaType": "application/json"}]}
    if incident:
        message["metadata"] = {INCIDENT_META: incident}
    return {"jsonrpc": "2.0", "id": "r1", "method": method, "params": {"message": message, "configuration": {}}}


async def post_a2a(http: httpx.AsyncClient, agent: str, body: dict, token: str | None, incident: str | None = "inc-1",
                   **override: str) -> httpx.Response:
    headers = {"content-type": "application/json", "a2a-version": "1.0"}
    if token:
        headers["authorization"] = f"Bearer {token}"
    if incident:
        headers[INCIDENT_HEADER] = incident
    headers.update(override)
    return await http.post(f"/a2a/{agent}/", content=json.dumps(body), headers=headers)


def human(keydir: Path, name: str = "alice") -> str:
    return human_token(name, (keydir / "humans" / f"{name}.pem").read_bytes(), now=fake_time.now())


def records(gateway: Gateway) -> list[dict]:
    path = gateway.s.data_dir / "decisions.jsonl"
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []


def result_of(r: httpx.Response) -> dict:
    return r.json().get("result") or {}
