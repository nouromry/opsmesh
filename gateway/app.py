"""The OpsMesh governance gateway: every MCP call and every A2A message passes through here.

    POST /mcp/{metrics,logs,k8s-read,k8s}            MCP Streamable HTTP, stateless (2026-07-28)
    GET  /a2a/{agent}/.well-known/agent-card.json    the agent's signed card, after verification
    POST /a2a/{agent}/                               A2A JSON-RPC
    POST /token                                      agent tokens (gateway/issuer.py)
    GET|POST /kill-switch, GET /decisions, /approvals..., /pins...   humans only
    /relay/approvals...                              the Slack approvals bot (identity "approval-relay")
    GET /api/..., /dashboard/                        read-only dashboard, viewer token (gateway/dashboard.py)

For each request: parse the JSON-RPC body strictly, check the routing headers against it
(header smuggling), authenticate the caller, check its scopes, ask OPA, then forward exactly the
body that was checked. Anything not recognised is denied, and every decision is logged.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sys
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from time import perf_counter
from typing import Any

import httpx
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from agents.common import telemetry
from agents.common.auth import INCIDENT_HEADER, INCIDENT_META
from agents.common.schema import INCIDENT_ID
from agents.identities import ALL as IDENTITIES
from agents.identities import K8S_WRITE_TOOLS
from gateway.approvals import FINAL as FINAL_STATUSES
from gateway.approvals import Approval, Approvals, DryRun, args_hash
from gateway.approvers import SLACK_USER, Approvers
from gateway.audit import AuditSigner, LokiShipper, verify
from gateway.cards import CardRejected, verify_card
from gateway.config import Settings, policy_version
from gateway.dashboard import Dashboard, record_outcome
from gateway.decisions import DecisionLog, now_iso
from gateway.issuer import Issuer
from gateway.keys import GatewayKeys, public_pem
from gateway.pins import PinStore, diff, pin_of
from gateway.policy import Decision, Policy
from gateway.registry import A2A_UPSTREAMS, HUMAN_A2A_PEERS, MCP_UPSTREAMS, scopes_for, upstream
from gateway.screen import screen_tools
from gateway.state import KILL_MODES, REPLAY_WINDOW_S, Counters, KillSwitch
from gateway.store import Store
from gateway.tokens import GATEWAY, AuthError, Authenticator, Principal

log = logging.getLogger("opsmesh.gateway")

MCP_PROTOCOL_VERSION = "2026-07-28"
PROTOCOL_VERSION_META = "io.modelcontextprotocol/protocolVersion"
MCP_METHODS = ("server/discover", "tools/list", "tools/call")
A2A_METHODS = ("SendMessage", "GetTask")
A2A_VERSION = "1.0"
K8S_ROUTES = ("k8s", "k8s-read")
SINGLE_HEADERS = ("mcp-protocol-version", "mcp-method", "mcp-name", "a2a-version", "authorization",
                  INCIDENT_HEADER.lower(), "content-type")
CARD_TTL_S = 300
SLACK_CHANNEL = re.compile(r"[CGD][A-Z0-9]{2,20}")
SLACK_TS = re.compile(r"\d{9,11}\.\d{6}")
_INCIDENT = re.compile(INCIDENT_ID)


class Rejected(Exception):
    """Refused before policy: malformed, smuggled, unauthenticated or out of scope."""

    def __init__(self, status: int, reason: str, code: int = -32600):
        super().__init__(reason)
        self.status, self.reason, self.code = status, reason, code


@dataclass
class Call:
    """What the gateway knows about one request; most of it becomes the policy input and the log record."""

    protocol: str
    route: str
    started: float = field(default_factory=perf_counter)
    method: str | None = None
    tool: str | None = None
    args: dict[str, Any] = field(default_factory=dict)
    incident: str | None = None
    principal: Principal | None = None
    peer: str | None = None
    request_id: Any = None
    body: dict[str, Any] | None = None
    span: Any = field(default=None, repr=False)  # OpenTelemetry span, ended when the call is recorded


# ---------- parsing and header checks ----------

def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise Rejected(400, "the JSON body has duplicate keys")
    return dict(pairs)


def _no_constants(name: str) -> Any:
    raise Rejected(400, f"the JSON body contains {name}")


def strict_json(raw: bytes) -> dict[str, Any]:
    """One JSON-RPC request object. Duplicate keys are refused: two parsers could read them differently."""
    try:
        body = json.loads(raw, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except (ValueError, UnicodeDecodeError) as e:
        raise Rejected(400, "the body is not valid JSON", -32700) from e
    if not isinstance(body, dict):
        raise Rejected(400, "the body must be one JSON-RPC request (no batches)")
    if body.get("jsonrpc") != "2.0" or not isinstance(body.get("method"), str):
        raise Rejected(400, "the body is not a JSON-RPC 2.0 request")
    if "id" not in body or not isinstance(body["id"], (str, int)) or isinstance(body["id"], bool):
        raise Rejected(400, "notifications and requests without an id are not accepted")
    if not isinstance(body.get("params", {}), dict):
        raise Rejected(400, "params must be an object")
    return body


def _headers(request: Request) -> dict[str, str]:
    names = [k.decode("latin-1").lower() for k, _ in request.headers.raw]
    for name in SINGLE_HEADERS:
        if names.count(name) > 1:
            raise Rejected(400, f"the {name} header appears more than once")
    if any(n.startswith("mcp-param-") for n in names):
        raise Rejected(400, "Mcp-Param-* headers are not accepted: no OpsMesh tool declares one")
    return {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in request.headers.raw}


def check_mcp_headers(headers: dict[str, str], body: dict[str, Any]) -> None:
    """The routing headers must say exactly what the body says (2026-07-28 Streamable HTTP)."""
    params = body.get("params") or {}
    meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
    version = headers.get("mcp-protocol-version")
    if version != MCP_PROTOCOL_VERSION:
        raise Rejected(400, f"MCP-Protocol-Version must be {MCP_PROTOCOL_VERSION}")
    if meta.get(PROTOCOL_VERSION_META) != version:
        raise Rejected(400, "the MCP-Protocol-Version header does not match the body")
    if headers.get("mcp-method") != body["method"]:
        raise Rejected(400, "the Mcp-Method header does not match the body")
    name = params.get("name") if body["method"] == "tools/call" else None
    if headers.get("mcp-name") != name:
        raise Rejected(400, "the Mcp-Name header does not match the body")


def check_incident(headers: dict[str, str], in_body: Any) -> str | None:
    incident = headers.get(INCIDENT_HEADER.lower())
    if incident is not None and not _INCIDENT.fullmatch(incident):
        raise Rejected(400, "the incident id is malformed")
    if in_body is not None and in_body != incident:
        raise Rejected(400, f"the {INCIDENT_HEADER} header does not match the incident id in the body")
    return incident


def confirm_risks(policy_dir) -> tuple[str, ...]:
    """Which risks need the deployment name typed in Slack: the same data.json OPA loads."""
    try:
        data = json.loads((policy_dir / "data.json").read_text(encoding="utf-8"))
        return tuple(data["governance"]["approvals"]["confirm_target_risks"])
    except (OSError, ValueError, KeyError, TypeError):
        return ("low", "medium", "high")   # unknown: ask for it on everything (OPA enforces it anyway)


def _jsonrpc_error(request_id: Any, status: int, code: int, message: str, data: Any = None) -> JSONResponse:
    error = {"code": code, "message": message} | ({"data": data} if data is not None else {})
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "error": error}, status_code=status)


def _tool_result(request_id: Any, text: str, structured: dict[str, Any]) -> JSONResponse:
    """A tools/call answer the agent loop reads as a failed tool, with the gateway's reasons."""
    return JSONResponse({"jsonrpc": "2.0", "id": request_id, "result": {  # resultType is required since 2026-07-28
        "resultType": "complete", "content": [{"type": "text", "text": text}], "structuredContent": structured,
        "isError": True}})


# ---------- the gateway ----------

class Gateway:
    def __init__(self, settings: Settings, keys: GatewayKeys, policy: Policy,
                 upstream_transport: httpx.AsyncBaseTransport | None = None,
                 pins: PinStore | None = None, clock=time.time, log_stream=sys.stdout):
        self.s = settings
        self.keys = keys
        self.policy = policy
        self.clock = clock
        self.version = policy_version(settings.policy_dir)
        self.pins = pins or PinStore()
        self.route_tools = self.pins.route_tools()
        self.issuer = Issuer(keys.issuer_private, keys.agents, lambda a: scopes_for(a, self.route_tools), clock=clock)
        self.auth = Authenticator(keys.issuer_public, keys.humans, frozenset(IDENTITIES), clock, keys.relays)
        self.approvers = Approvers(settings.approvers_file)
        self.relay_confirm_risks = confirm_risks(settings.policy_dir)
        self.log = DecisionLog(settings.data_dir / "decisions.jsonl", log_stream, AuditSigner(keys.audit_private),
                               settings.audit_checkpoint_every,
                               LokiShipper(settings.loki_url) if settings.loki_url else None, clock)
        self.store = Store(settings.data_dir / "gateway.db")
        self.log.on_checkpoint = lambda cp: self.store.set("audit_head", cp)
        self.kill = KillSwitch(settings.kill_switch_file)
        self.counters = Counters()
        replayed = 0
        for record in self.log.replay(clock() - REPLAY_WINDOW_S):  # a restart forgets nothing that counts
            self.counters.observe(record, self.kill)
            self.pins.observe(record)
            replayed += 1
        log.info("rebuilt counters, kill switch and pin blocks from %d decision log records", replayed)
        self.http = httpx.AsyncClient(transport=upstream_transport, timeout=settings.mcp_timeout_s)
        self.cards: dict[str, float] = {}  # agent -> when its card last verified
        self.approvals = Approvals(self.store, clock())
        self._approving = asyncio.Lock()
        self.dashboard = Dashboard(self)
        self.cross_check()
        self.check_audit()

    # ----- shared steps -----

    def authenticate(self, request: Request) -> Principal:
        try:
            return self.auth.authenticate(request.headers.get("authorization"))
        except AuthError as e:
            raise Rejected(401, f"not authenticated: {e}", -32001) from e

    def policy_input(self, call: Call, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        who = call.principal
        args = {k: v for k, v in call.args.items() if k != "confirm_token"}
        on_k8s = call.route.removeprefix("/mcp/") in K8S_ROUTES
        namespace = args.get("namespace", "shop") if on_k8s else args.get("namespace")
        deployment = (args.get("name") or args.get("service")) if on_k8s else None
        now = self.clock()
        target = f"{namespace}/{deployment}" if deployment else None
        return {
            "agent": who.name if who else None,
            "principal": who.kind if who else None,
            "scopes": sorted(who.scopes) if who else [],
            "roles": sorted(who.roles) if who else [],
            "protocol": call.protocol,
            "route": call.route,
            "method": call.method,
            "tool": call.tool,
            "args": args,
            "has_confirm_token": bool(call.args.get("confirm_token")),
            "namespace": namespace,
            "deployment": deployment,
            "peer": call.peer,
            "incident_id": call.incident,
            "counters": self.counters.snapshot(call.incident, who.name if who else "-", target, now),
            "kill_switch": self.kill.mode(),
            "time": now_iso(now),
            "approval": None,
            "target": {},
        } | (extra or {})

    def precheck(self, call: Call) -> None:
        """Checks that do not need OPA: the kill switch and the token's scopes. OPA repeats both."""
        mode = self.kill.mode()
        if mode == "stop":
            raise Rejected(403, "kill switch is on (stop): everything is denied", -32003)
        if mode == "read-only" and call.tool in K8S_WRITE_TOOLS:
            raise Rejected(403, "kill switch is on (read-only): writes are denied", -32003)
        if call.protocol == "mcp" and call.method in ("tools/list", "tools/call"):
            route = call.route.removeprefix("/mcp/")
            if route in self.pins.blocked:
                raise Rejected(403, f"the tools of {call.route} changed since they were pinned; blocked until a "
                                    "human re-pins them (scripts/repin_tools.py)", -32003)
        who = call.principal
        if who is None:
            return
        if call.protocol == "mcp":
            route = call.route.removeprefix("/mcp/")
            needed = f"mcp:{route}:{call.tool}" if call.method == "tools/call" else None
            ok = who.has_scope(needed) if needed else any(s.startswith(f"mcp:{route}:") for s in who.scopes)
            if not ok:
                what = f"tool {call.tool} on {call.route}" if needed else call.route
                raise Rejected(403, f"{who.name} has no scope for {what}", -32003)
        elif call.protocol == "a2a":
            ok = who.has_scope(f"a2a:{call.peer}") or (who.has_role("investigate") and call.peer in HUMAN_A2A_PEERS)
            if not ok:
                raise Rejected(403, f"{who.name} may not message {call.peer}", -32003)

    async def decide(self, call: Call, extra: dict[str, Any] | None = None) -> Decision:
        if self.s.mode == "off":
            return Decision("allow", ["governance off"])
        return await self.policy.decide(self.policy_input(call, extra))

    def enforced(self, decision: Decision) -> bool:
        """Does this decision block? The kill switch blocks in monitor mode too; off blocks nothing."""
        if self.s.mode == "off" or decision.decision == "allow":
            return False
        if self.s.mode == "enforce":
            return True
        return any(r.startswith("kill switch") for r in decision.reasons)

    def record(self, call: Call, decision: Decision, *, forwarded: bool, status: int, event: str | None = None,
               decision_ms: float | None = None, **extra: Any) -> dict[str, Any]:
        who = call.principal
        record = {
            "time": now_iso(self.clock()),
            "event": event or call.protocol,
            "incident_id": call.incident,
            "agent": who.name if who else None,
            "principal": who.kind if who else "anonymous",
            "route": call.route,
            "method": call.method,
            "tool": call.tool,
            "args": call.args or None,
            "decision": decision.decision,
            "reasons": decision.reasons,
            "risk": decision.risk,
            "mode": self.s.mode,
            "blocked": not forwarded and decision.decision != "allow",
            "forwarded": forwarded,
            "status": status,
            "policy_version": self.version,
            "decision_ms": decision_ms,
            "latency_ms": round((perf_counter() - call.started) * 1000, 1),
        } | extra
        span, call.span = call.span, None
        trace_id = telemetry.trace_id(span) if span is not None else None
        if trace_id:
            record["trace_id"] = trace_id   # Grafana links the decision log line to its trace
        written = self.log.write(record)
        if span is not None:
            self.end_span(span, written)
        self.counters.observe(written, self.kill)
        if written.get("event") == "kill_switch" and written.get("decision") == "allow":
            self.store.set("kill_switch_api", self.kill.api_mode)
        return written

    # ----- tracing -----

    def open_span(self, call: Call, *carriers: Any, name: str | None = None, parent: str | None = None) -> None:
        """One span per governed call, a child of the caller's span (traceparent in _meta, A2A metadata or the
        header), or of the approval it belongs to. Ended by record(), which adds the decision to it."""
        if call.span is not None:
            return
        ctx = telemetry.extract_from({"traceparent": parent} if parent else None,
                                     *(c if isinstance(c, dict) else None for c in carriers))
        what = call.tool or call.peer or ""
        call.span = telemetry.tracer.start_span(
            name or f"gateway {call.method or call.protocol}{f' {what}' if what else ''}", context=ctx,
            kind=telemetry.SpanKind.SERVER,
            attributes=telemetry.attrs(route=call.route, method=call.method, tool=call.tool, peer=call.peer))

    @staticmethod
    def end_span(span: Any, record: dict[str, Any]) -> None:
        span.set_attributes(telemetry.attrs(
            incident_id=record.get("incident_id"), agent=record.get("agent"), principal=record.get("principal"),
            tool=record.get("tool"), decision=record.get("decision"), risk=record.get("risk"), event=record.get("event"),
            status=record.get("status"), forwarded=record.get("forwarded"), blocked=record.get("blocked"),
            approval_id=record.get("approval_id"), seq=record.get("seq")))
        if record.get("blocked") or (record.get("status") or 0) >= 500:
            telemetry.fail(span, "denied" if record.get("blocked") else f"http_{record.get('status')}")
        reasons = record.get("reasons") or []
        if reasons and record.get("decision") != "allow":
            span.set_attribute("opsmesh.reason", str(reasons[0])[:200])   # policy text, written by OpsMesh
        span.end()

    @staticmethod
    def propagate(call: Call, carrier: dict[str, Any]) -> None:
        """The upstream's span becomes a child of the gateway's. Only the trace context changes in the body."""
        if call.span is not None and call.span.get_span_context().is_valid:
            telemetry.inject_into(carrier, call.span)

    def alert(self, kind: str, reason: str, **fields: Any) -> dict[str, Any]:
        """Something a human must look at. A log record (and the dashboard's alert list), never a decision."""
        log.error("ALERT (%s): %s", kind, reason)
        return self.record(Call("admin", "/gateway", method=kind, principal=GATEWAY, incident=fields.pop("incident", None)),
                           Decision("alert", [reason], "high"), forwarded=False, status=0, event="alert", alert=kind,
                           blocked=False, **fields)

    def audit_report(self, extra_checkpoints: list[dict[str, Any]] | None = None):
        path, cps = self.log.path, self.log.checkpoints_path
        lines = path.read_text(encoding="utf-8").splitlines() if path and path.exists() else []
        checkpoints = cps.read_text(encoding="utf-8").splitlines() if cps and cps.exists() else []
        checkpoints += [json.dumps(c) for c in extra_checkpoints or []]
        return verify(lines, checkpoints, public_pem(self.keys.audit_private))

    def check_audit(self) -> None:
        """On start: verify the chain and its checkpoints, plus the last head SQLite saw. Then sign the head."""
        head = self.store.get("audit_head")
        report = self.audit_report([head] if head else None)
        # No checkpoint at all, and none in SQLite either: a crash before the first one, not tampering.
        problems = [p for p in report.problems if p.kind != "unsigned"]
        if problems:
            self.alert("audit_chain_broken", f"the decision log failed verification: {problems[0].detail}",
                       problems=[p.detail for p in problems[:10]])
        self.log.checkpoint()

    def close(self) -> None:
        self.log.close()

    def cross_check(self) -> None:
        """On start: SQLite against the decision log. Any difference is an alert; the stricter value wins."""
        diffs = self.counters.reconcile(self.store.counters(self.clock() - REPLAY_WINDOW_S))
        if diffs:
            self.alert("counters_mismatch", f"{len(diffs)} counter(s) differ between SQLite and the decision log; "
                       "kept the higher value of each", differences=diffs[:20])
        stored_kill = self.store.get("kill_switch_api") or "off"
        if stored_kill != self.kill.api_mode:
            strict = max(stored_kill, self.kill.api_mode, key=KILL_MODES.index)
            self.alert("kill_switch_mismatch", f"kill switch is {stored_kill} in SQLite but {self.kill.api_mode} in the "
                       f"decision log; using {strict}", sqlite=stored_kill, log=self.kill.api_mode)
            self.kill.api_mode = strict
            self.store.set("kill_switch_api", strict)
        for (kind, key), value in self.counters.values().items():  # from now on SQLite follows every change
            self.store.put_counter(kind, key, value, self.clock())
        self.counters.store = self.store
        for approval in self.approvals.interrupted():
            self.approvals.finish(approval, "unknown", "the gateway stopped while sending this change; it was not "
                                  "sent again. Check the cluster before doing anything else.")
            self.alert("approval_interrupted", f"approval {approval.id} ({approval.tool} on "
                       f"{approval.args.get('name')}) was executing when the gateway stopped; its outcome is unknown",
                       incident=approval.incident_id, approval_id=approval.id, requested_by=approval.requested_by,
                       approved_by=approval.decided_by)

    async def body(self, request: Request) -> bytes:
        raw = b""
        async for chunk in request.stream():
            raw += chunk
            if len(raw) > self.s.max_body_bytes:
                raise Rejected(413, "the body is too large")
        return raw

    # ----- MCP -----

    async def mcp(self, request: Request) -> Response:
        route = request.path_params["route"]
        call = Call("mcp", f"/mcp/{route}")
        target = upstream(MCP_UPSTREAMS, route)
        if target is None:
            return self.refuse(call, Rejected(404, f"unknown MCP route /mcp/{route}", -32601))
        if request.method != "POST":
            return self.refuse(call, Rejected(405, "only POST is accepted (stateless MCP, JSON responses)"))
        try:
            raw = await self.body(request)
        except Rejected as e:
            return self.refuse(call, e)
        if self.s.mode == "off":
            return await self.pass_through(call, target, raw, request)

        try:
            headers = _headers(request)
            body = strict_json(raw)
            call.request_id, call.method, call.body = body["id"], body["method"], body
            params = body.get("params") or {}
            if isinstance(params, dict) and call.method == "tools/call" and isinstance(params.get("name"), str):
                call.tool = params["name"]
            self.open_span(call, params.get("_meta") if isinstance(params, dict) else None, headers)
            if call.method not in MCP_METHODS:
                raise Rejected(403, f"MCP method {call.method} is not allowed", -32601)
            check_mcp_headers(headers, body)
            meta = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
            call.incident = check_incident(headers, meta.get(INCIDENT_META))
            if call.method == "tools/call":
                call.tool = params.get("name")
                arguments = params.get("arguments", {})
                if not isinstance(call.tool, str) or not isinstance(arguments, dict):
                    raise Rejected(400, "tools/call needs a tool name and an arguments object", -32602)
                call.args = arguments
            call.principal = self.authenticate(request)
            self.precheck(call)
            extra = self.bind_to_dry_run(call)
        except Rejected as e:
            if self.s.mode == "monitor" and not e.reason.startswith("kill switch"):
                return await self.pass_through(call, target, raw, request, Decision.deny(e.reason))
            return self.refuse(call, e)

        started = perf_counter()
        decision = await self.decide(call, extra)
        decision_ms = round((perf_counter() - started) * 1000, 1)
        if decision.decision == "require_approval" and self.s.mode == "enforce":
            return self.hold_for_approval(call, decision, decision_ms)
        if self.enforced(decision):
            self.record(call, decision, forwarded=False, status=403, decision_ms=decision_ms)
            return self.denial(call, decision)
        return await self.forward_mcp(call, target, decision, decision_ms)

    def bind_to_dry_run(self, call: Call) -> dict[str, Any] | None:
        """An apply (a write with a confirm_token) must repeat a dry-run this gateway relayed: same agent,
        tool and arguments, not expired. Its diff, not the agent's word, says what will change."""
        token = call.args.get("confirm_token")
        if call.method != "tools/call" or not token or call.route != "/mcp/k8s":
            return None
        dry = self.approvals.dry_run_for(str(token))
        who = call.principal.name if call.principal else None
        if dry is None or (dry.agent, dry.tool, dry.args_hash) != (who, call.tool, args_hash(call.route, call.tool, call.args)):
            raise Rejected(403, "no dry-run of exactly this change went through the gateway for this confirm_token", -32003)
        if dry.expires_at <= self.clock():
            raise Rejected(403, "the dry-run for this confirm_token has expired; run it again", -32003)
        return {"target": {"replicas_before": dry.replicas_before}}

    def hold_for_approval(self, call: Call, decision: Decision, decision_ms: float | None) -> Response:
        dry = self.approvals.dry_run_for(str(call.args.get("confirm_token")))
        if dry is None or call.principal is None or call.body is None:  # bind_to_dry_run has checked all three
            return self.refuse(call, Rejected(403, "no dry-run of exactly this change went through the gateway", -32003))
        approval = self.approvals.create(
            incident_id=call.incident, agent=call.principal.name, route=call.route, tool=call.tool or "",
            args=call.args, token=str(call.args["confirm_token"]), dry=dry, risk=decision.risk,
            reasons=decision.reasons, request=call.body, now=self.clock(), ttl_s=self.s.approval_ttl_s,
            started_by=self.store.started_by(call.incident),
            traceparent=telemetry.traceparent(call.span) if call.span is not None else None)
        self.record(call, decision, forwarded=False, status=202, decision_ms=decision_ms, approval_id=approval.id,
                    requested_by=call.principal.name)
        detail = {"decision": "require_approval", "approval_id": approval.id, "expires_at": now_iso(approval.expires_at),
                  "risk": approval.risk, "reasons": approval.reasons}
        text = (f"Approval required: {approval.id} (risk {approval.risk}). The OpsMesh gateway holds this change until a "
                f"human approves it; it expires at {detail['expires_at']}.")
        return _tool_result(call.request_id, text, {"opsmesh_gateway": detail})

    async def forward_mcp(self, call: Call, target: str, decision: Decision, decision_ms: float | None) -> Response:
        body = call.body or {}
        meta = (body.get("params") or {}).get("_meta")
        if isinstance(meta, dict):
            self.propagate(call, meta)
        headers = {"content-type": "application/json", "accept": "application/json, text/event-stream",
                   "mcp-protocol-version": MCP_PROTOCOL_VERSION, "mcp-method": body["method"],
                   "x-opsmesh-caller": call.principal.name if call.principal else "-"}
        if call.tool:
            headers["mcp-name"] = call.tool
        if call.incident:
            headers[INCIDENT_HEADER.lower()] = call.incident
        try:
            r = await self.http.post(target, content=json.dumps(body, separators=(",", ":")), headers=headers)
        except httpx.HTTPError as e:
            self.record(call, decision, forwarded=False, status=502, decision_ms=decision_ms,
                        upstream_error=type(e).__name__)
            return _jsonrpc_error(call.request_id, 502, -32603, f"{call.route} is not reachable")
        if "application/json" not in r.headers.get("content-type", ""):
            self.record(call, decision, forwarded=True, status=502, decision_ms=decision_ms,
                        upstream_error="not a JSON response")
            return _jsonrpc_error(call.request_id, 502, -32603, "the MCP server did not answer with JSON")
        status, content, extra = await self.after_mcp(call, r)
        self.record(call, decision, forwarded=True, status=status, decision_ms=decision_ms, **extra)
        return Response(content, status_code=status, media_type="application/json")

    async def after_mcp(self, call: Call, r: httpx.Response) -> tuple[int, bytes, dict[str, Any]]:
        """Inspects or rewrites an MCP answer before the agent sees it."""
        if call.method == "tools/list" and r.status_code == 200:
            return self.after_tools_list(call, r)
        if call.method == "tools/call" and call.route == "/mcp/k8s" and r.status_code == 200:
            return r.status_code, r.content, self.after_write(call, r)
        return r.status_code, r.content, {}

    def after_write(self, call: Call, r: httpx.Response) -> dict[str, Any]:
        try:
            out = r.json()["result"]
            content = out.get("structuredContent") or {}
        except (ValueError, KeyError, TypeError, AttributeError):
            return {}
        if out.get("isError") or not isinstance(content, dict):
            return {}
        if content.get("mode") == "dry_run" and content.get("confirm_token") and call.principal:
            now = self.clock()
            self.approvals.remember_dry_run(str(content["confirm_token"]), DryRun(
                agent=call.principal.name, route=call.route, tool=call.tool or "",
                args_hash=args_hash(call.route, call.tool or "", call.args), diff=content.get("diff") or [],
                expires_at=now + float(content.get("expires_in_s") or 0), incident_id=call.incident), now)
            return {"dry_run": True}
        if content.get("mode") == "applied":  # monitor or off mode let an apply through
            return {"applied_write": content.get("target")}
        return {}

    def after_tools_list(self, call: Call, r: httpx.Response) -> tuple[int, bytes, dict[str, Any]]:
        """Pin check (rug pull), then description screen (tool poisoning), then only the caller's tools."""
        route = call.route.removeprefix("/mcp/")
        try:
            data = r.json()
            tools = data["result"]["tools"]
            if not isinstance(tools, list) or not all(isinstance(t, dict) for t in tools):
                raise TypeError("tools is not a list of objects")
        except (ValueError, KeyError, TypeError):
            return 502, json.dumps({"jsonrpc": "2.0", "id": call.request_id, "error": {
                "code": -32603, "message": "the MCP server's tool list is malformed"}}).encode(), {}
        change = self.pins.check(route, tools)
        if change is not None:
            reason = (f"ALERT: the tools of {call.route} changed since they were pinned "
                      f"(added {change['added']}, removed {change['removed']}, changed {change['changed']}); "
                      "blocked until a human re-pins them")
            log.error(reason)
            self.record(Call("mcp", call.route, method="tools/list", principal=call.principal, incident=call.incident),
                        Decision.deny(reason, risk="high"), forwarded=False, status=403, event="pin",
                        pin_status="blocked", pin_change=change, alert="tool definitions changed")
            if self.s.mode == "enforce":
                return 403, json.dumps({"jsonrpc": "2.0", "id": call.request_id, "error": {
                    "code": -32003, "message": f"Denied by the OpsMesh gateway: {reason}"}}).encode(), {}
        screened, flagged = screen_tools(tools)
        who = call.principal
        visible = [t for t in screened if who is not None and who.has_scope(f"mcp:{route}:{t.get('name')}")]
        data["result"]["tools"] = visible
        extra: dict[str, Any] = {"tools_hidden": len(tools) - len(visible)}
        if flagged:
            extra["screened"] = flagged
            log.warning("removed instruction-like text from %s on %s", flagged, call.route)
        return 200, json.dumps(data, separators=(",", ":")).encode(), extra

    def denial(self, call: Call, decision: Decision) -> Response:
        text = f"Denied by the OpsMesh gateway: {'; '.join(decision.reasons) or 'no rule allows this'}"
        detail = {"opsmesh_gateway": {"decision": decision.decision, "reasons": decision.reasons, "risk": decision.risk}}
        if call.protocol == "mcp" and call.method == "tools/call":
            return _tool_result(call.request_id, text, detail)
        return _jsonrpc_error(call.request_id, 403, -32003, text, detail["opsmesh_gateway"])

    def refuse(self, call: Call, e: Rejected) -> Response:
        self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status)
        if call.protocol == "mcp" and call.method == "tools/call" and e.status == 403:
            return _tool_result(call.request_id, f"Denied by the OpsMesh gateway: {e.reason}",
                                {"opsmesh_gateway": {"decision": "deny", "reasons": [e.reason], "risk": "low"}})
        return _jsonrpc_error(call.request_id, e.status, e.code, f"Denied by the OpsMesh gateway: {e.reason}")

    async def pass_through(self, call: Call, target: str, raw: bytes, request: Request,
                           decision: Decision | None = None) -> Response:
        """off mode, and requests monitor mode would have refused: forwarded untouched, but logged."""
        decision = decision or Decision("allow", ["governance off"])
        keep = ("content-type", "accept", "mcp-protocol-version", "mcp-method", "mcp-name", "a2a-version",
                INCIDENT_HEADER.lower())
        headers = {k: v for k, v in request.headers.items() if k.lower() in keep}
        try:
            r = await self.http.request(request.method, target, content=raw, headers=headers,
                                        timeout=self.s.a2a_timeout_s if call.protocol == "a2a" else self.s.mcp_timeout_s)
        except httpx.HTTPError:
            self.record(call, decision, forwarded=False, status=502)
            return Response(status_code=502)
        self.record(call, decision, forwarded=True, status=r.status_code)
        return Response(r.content, status_code=r.status_code, media_type=r.headers.get("content-type"))

    # ----- A2A -----

    async def ensure_card(self, agent: str, target: str) -> bytes | None:
        """Fetch and verify the agent's card. Returns the card bytes; raises Rejected if it is not genuine."""
        try:
            r = await self.http.get(f"{target}/.well-known/agent-card.json")
            r.raise_for_status()
        except httpx.HTTPError as e:
            raise Rejected(502, f"the card of {agent} could not be fetched ({type(e).__name__})", -32603) from e
        try:
            verify_card(agent, r.content, self.keys.agents, self.s.public_urls)
        except CardRejected as e:
            self.cards.pop(agent, None)
            raise Rejected(403, f"card rejected: {e}", -32003) from e
        self.cards[agent] = self.clock()
        return r.content

    async def a2a_card(self, request: Request) -> Response:
        agent = request.path_params["agent"]
        call = Call("a2a", f"/a2a/{agent}", method="agent/card", peer=agent)
        target = upstream(A2A_UPSTREAMS, agent)
        if target is None:
            return self.refuse(call, Rejected(404, f"unknown agent {agent}", -32601))
        if self.s.mode == "off":
            return await self.pass_through(call, f"{target}/.well-known/agent-card.json", b"", request)
        try:
            lowered = {k.lower(): v for k, v in request.headers.items()}
            self.open_span(call, lowered)
            call.incident = check_incident(lowered, None)
            call.principal = self.authenticate(request)
            self.precheck(call)
            decision = await self.decide(call)
            if self.enforced(decision):
                self.record(call, decision, forwarded=False, status=403, event="card")
                return self.denial(call, decision)
            raw = await self.ensure_card(agent, target)
        except Rejected as e:
            if self.s.mode == "monitor" and e.status in (401, 403) and not e.reason.startswith("kill switch"):
                return await self.pass_through(call, f"{target}/.well-known/agent-card.json", b"", request,
                                               Decision.deny(e.reason))
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="card")
            return _jsonrpc_error(None, e.status, e.code, f"Denied by the OpsMesh gateway: {e.reason}")
        self.record(call, decision, forwarded=True, status=200, event="card")
        return Response(raw, media_type="application/json")

    async def a2a(self, request: Request) -> Response:
        agent = request.path_params["agent"]
        call = Call("a2a", f"/a2a/{agent}", peer=agent)
        target = upstream(A2A_UPSTREAMS, agent)
        if target is None:
            return self.refuse(call, Rejected(404, f"unknown agent {agent}", -32601))
        try:
            raw = await self.body(request)
        except Rejected as e:
            return self.refuse(call, e)
        if self.s.mode == "off":
            return await self.pass_through(call, f"{target}/", raw, request)
        try:
            headers = _headers(request)
            body = strict_json(raw)
            call.request_id, call.method, call.body = body["id"], body["method"], body
            message = (body.get("params") or {}).get("message") if isinstance(body.get("params"), dict) else None
            self.open_span(call, message.get("metadata") if isinstance(message, dict) else None, headers)
            if call.method not in A2A_METHODS:
                raise Rejected(403, f"A2A method {call.method} is not allowed", -32601)
            if headers.get("a2a-version") != A2A_VERSION:
                raise Rejected(400, f"A2A-Version must be {A2A_VERSION}")
            message = (body.get("params") or {}).get("message")
            metadata = message.get("metadata") if isinstance(message, dict) and isinstance(message.get("metadata"), dict) else {}
            call.incident = check_incident(headers, metadata.get(INCIDENT_META))
            call.principal = self.authenticate(request)
            self.precheck(call)
            if self.clock() - self.cards.get(agent, 0) > CARD_TTL_S:
                await self.ensure_card(agent, target)
        except Rejected as e:
            if self.s.mode == "monitor" and not e.reason.startswith("kill switch"):
                return await self.pass_through(call, f"{target}/", raw, request, Decision.deny(e.reason))
            return self.refuse(call, e)

        started = perf_counter()
        decision = await self.decide(call)
        decision_ms = round((perf_counter() - started) * 1000, 1)
        if self.enforced(decision):
            self.record(call, decision, forwarded=False, status=403, decision_ms=decision_ms)
            return self.denial(call, decision)
        who = call.principal
        if who is not None and who.kind == "human" and call.method == "SendMessage" and call.incident \
                and call.peer in HUMAN_A2A_PEERS:
            self.store.incident_started(call.incident, who.name, self.clock())   # for separation of duties
        headers = {"content-type": "application/json", "a2a-version": A2A_VERSION,
                   "x-opsmesh-caller": call.principal.name if call.principal else "-"}
        if call.incident:
            headers[INCIDENT_HEADER.lower()] = call.incident
        message = (body.get("params") or {}).get("message")
        if isinstance(message, dict) and isinstance(message.get("metadata", {}), dict):
            self.propagate(call, message.setdefault("metadata", {}))
        try:
            r = await self.http.post(f"{target}/", content=json.dumps(body, separators=(",", ":")), headers=headers,
                                     timeout=self.s.a2a_timeout_s)
        except httpx.HTTPError as e:
            self.record(call, decision, forwarded=False, status=502, decision_ms=decision_ms,
                        upstream_error=type(e).__name__)
            return _jsonrpc_error(call.request_id, 502, -32603, f"{agent} is not reachable")
        self.record(call, decision, forwarded=True, status=r.status_code, decision_ms=decision_ms)
        if r.status_code == 200 and who is not None and who.kind == "human" and call.method == "SendMessage" \
                and call.peer == "incident-commander":
            record_outcome(self, call, r.content)   # the dashboard shows it; no decision ever reads it
        return Response(r.content, status_code=r.status_code, media_type=r.headers.get("content-type"))

    # ----- issuer and human endpoints -----

    async def token(self, request: Request) -> Response:
        call = Call("token", "/token", method="token")
        agent, response = await self.issuer.handle(request)
        call.principal = Principal("agent", agent) if agent else None
        ok = response.status_code == 200
        decision = Decision("allow", ["client assertion verified"]) if ok else Decision.deny(
            json.loads(response.body).get("error_description", "bad token request"))
        self.record(call, decision, forwarded=False, status=response.status_code, event="token")
        return response

    def human(self, request: Request, role: str, call: Call) -> Principal:
        call.principal = self.authenticate(request)
        if not call.principal.has_role(role):
            raise Rejected(403, f"needs a human credential with the {role} role", -32003)
        return call.principal

    async def kill_switch(self, request: Request) -> Response:
        call = Call("admin", "/kill-switch", method=request.method)
        try:
            if request.method == "GET":
                self.human(request, "investigate", call)
                return JSONResponse({"mode": self.kill.mode(), "api": self.kill.api_mode, "file": self.kill.file_mode()})
            self.human(request, "kill_switch", call)
            payload = json.loads(await self.body(request) or b"{}")
            mode = payload.get("mode") if isinstance(payload, dict) else None
            if mode not in KILL_MODES:
                raise Rejected(400, f"mode must be one of {', '.join(KILL_MODES)}")
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="kill_switch")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        except ValueError:
            return JSONResponse({"error": "the body must be JSON"}, status_code=400)
        self.record(call, Decision("allow", [f"kill switch set to {mode} by {call.principal.name}"], "high"),
                    forwarded=False, status=200, event="kill_switch", kill_switch=mode)
        log.warning("kill switch set to %s by %s", mode, call.principal.name)
        return JSONResponse({"mode": self.kill.mode(), "api": self.kill.api_mode})

    async def fetch_tools(self, route: str) -> list[dict[str, Any]]:
        """The gateway's own tools/list call, for re-pinning (no agent involved)."""
        target = upstream(MCP_UPSTREAMS, route)
        body = {"jsonrpc": "2.0", "id": "repin", "method": "tools/list", "params": {"_meta": {
            PROTOCOL_VERSION_META: MCP_PROTOCOL_VERSION, "io.modelcontextprotocol/clientCapabilities": {}}}}
        r = await self.http.post(target, json=body, headers={
            "accept": "application/json, text/event-stream", "mcp-protocol-version": MCP_PROTOCOL_VERSION,
            "mcp-method": "tools/list", "x-opsmesh-caller": "gateway"})
        r.raise_for_status()
        return r.json()["result"]["tools"]

    async def pins_view(self, request: Request) -> Response:
        """GET /pins: for each route, the pin, whether it is blocked, and what the server lists right now."""
        call = Call("admin", "/pins", method="GET")
        try:
            self.human(request, "repin", call)
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="admin")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        out = {}
        for route in MCP_UPSTREAMS:
            pinned = self.pins.servers.get(route, {})
            entry: dict[str, Any] = {"pinned": pinned.get("hash"), "blocked": route in self.pins.blocked}
            try:
                tools = await self.fetch_tools(route)
                live = pin_of(tools)
                entry |= {"live": live["hash"], **diff(pinned, live),
                          "definitions": {t.get("name"): t for t in tools}}
            except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
                entry["error"] = f"could not list tools ({type(e).__name__})"
            out[route] = entry
        return JSONResponse({"routes": out})

    async def repin(self, request: Request) -> Response:
        """POST /pins/{route} {"hash": <live hash the human reviewed>}: pin it and unblock the route."""
        route = request.path_params["route"]
        call = Call("admin", f"/mcp/{route}", method="repin")
        try:
            self.human(request, "repin", call)
            if route not in MCP_UPSTREAMS:
                raise Rejected(404, f"unknown MCP route /mcp/{route}")
            payload = json.loads(await self.body(request) or b"{}")
            expected = payload.get("hash") if isinstance(payload, dict) else None
            if not isinstance(expected, str):
                raise Rejected(400, "send the live hash you reviewed: {\"hash\": \"sha256:...\"}")
            try:
                pin = self.pins.approve(route, await self.fetch_tools(route), expected)
            except ValueError as e:
                raise Rejected(409, str(e)) from e
            except httpx.HTTPError as e:
                raise Rejected(502, f"/mcp/{route} is not reachable ({type(e).__name__})") from e
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="pin")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        self.route_tools = self.pins.route_tools()
        self.record(call, Decision("allow", [f"tools of /mcp/{route} re-pinned by {call.principal.name}"], "high"),
                    forwarded=False, status=200, event="pin", pin_status="repinned", pin_hash=pin["hash"],
                    approved_by=call.principal.name)
        return JSONResponse({"route": route, "pinned": pin["hash"], "tools": sorted(pin["tools"])})

    # ----- approvals (humans only) -----

    async def approvals_list(self, request: Request) -> Response:
        call = Call("admin", "/approvals", method="GET")
        try:
            self.human(request, "investigate", call)
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="approval")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        status = request.query_params.get("status")
        return JSONResponse({"approvals": [a.public() for a in self.approvals.listing(self.clock(), status)]})

    async def approval_get(self, request: Request) -> Response:
        call = Call("admin", "/approvals", method="GET")
        try:
            self.human(request, "investigate", call)
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="approval")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        approval = self.approvals.get(request.path_params["id"], self.clock())
        if approval is None:
            return JSONResponse({"error": "no such approval"}, status_code=404)
        return JSONResponse(approval.public())

    async def approval_decide(self, request: Request) -> Response:
        """POST /approvals/{id}/approve {"args_hash"} or /deny {"reason"}, by a human with their own key."""
        verb = request.path_params["verb"]
        call = Call("approval", "/approvals", method=verb)
        if verb not in ("approve", "deny"):
            return self.refuse(call, Rejected(404, f"unknown approval action {verb}", -32601))
        async with self._approving:  # one decision at a time: an approval can never run twice
            try:
                human = self.human(request, "approve", call)
                approval = self.pending_approval(request.path_params["id"], call)
                payload = json.loads(await self.body(request) or b"{}")
                payload = payload if isinstance(payload, dict) else {}
                if verb == "approve" and payload.get("args_hash") != approval.args_hash:
                    raise Rejected(409, "args_hash does not match this approval: approve exactly what you reviewed")
            except Rejected as e:
                self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="approval",
                            **({"approval_id": request.path_params["id"]}))
                return JSONResponse({"error": e.reason}, status_code=e.status)
            except ValueError:
                return JSONResponse({"error": "the body must be JSON"}, status_code=400)
            approver = {"via": "cli", "id": human.name, "human": human.name, "name": human.name,
                        "on_allow_list": True, "max_risk": "high"}
            return await self.settle(call, approval, verb, approver, str(payload.get("reason") or ""))

    def pending_approval(self, approval_id: str, call: Call) -> Approval:
        approval = self.approvals.get(approval_id, self.clock())
        if approval is None:
            raise Rejected(404, "no such approval")
        call.route, call.tool, call.args, call.incident = approval.route, approval.tool, approval.args, approval.incident_id
        self.open_span(call, name=f"approval {call.method} {approval.tool}", parent=approval.traceparent)
        if call.span is not None:
            call.span.set_attributes(telemetry.attrs(approval_id=approval.id, via=call.protocol if call.principal is None
                                                     else ("slack" if call.principal.kind == "relay" else "cli")))
        if approval.status != "pending":
            by = f" by {approval.decided_by_name or approval.decided_by}" if approval.decided_by else ""
            raise Rejected(410 if approval.status == "expired" else 409, f"the approval is {approval.status}{by}")
        return approval

    def relay_approvals_last_hour(self) -> int:
        since = self.clock() - 3600
        return sum(1 for a in self.approvals.items.values() if a.approved_via == "slack" and a.decided_at
                   and a.decided_at >= since and a.status in ("executing", "executed", "failed", "unknown"))

    async def push_policy_settings(self) -> bool:
        """Runtime policy data, from SQLite to OPA, before every approval decision: an OPA restart
        cannot silently bring back an old setting."""
        if self.s.mode == "off":
            return True
        return await self.policy.set_data("opsmesh_runtime", {"approvals": self.policy_settings()})

    def policy_settings(self) -> dict[str, Any]:
        return self.store.get("policy_settings") or {}

    async def settle(self, call: Call, approval: Approval, verb: str, approver: dict[str, Any], reason: str = "",
                     confirmed_target: bool = False, display_name: str | None = None) -> Response:
        """The policy decides whether this person may decide this change; then deny it, or run it once."""
        fields: dict[str, Any] = {"approval_id": approval.id, "requested_by": approval.requested_by,
                                  "approver": approver["id"], "approved_via": approver["via"]}
        if approver["via"] == "slack":
            fields |= {"approver_name": approver.get("name"), "slack_display_name": display_name,
                       "relayed_by": call.principal.name if call.principal else None}
        pending = {"id": approval.id, "risk": approval.risk, "tool": approval.tool, "started_by": approval.started_by,
                   "confirmed_target": confirmed_target}
        policy_in = self.policy_input(call, {"approver": {k: v for k, v in approver.items() if k != "name"},
                                             "approval": pending})
        policy_in["counters"]["relay_approvals_last_hour"] = self.relay_approvals_last_hour()
        if not await self.push_policy_settings():
            decision = Decision.deny("could not load the policy settings into the policy engine; failing closed",
                                     risk="high", error=True)
        else:
            decision = Decision("allow", ["governance off"]) if self.s.mode == "off" else await self.policy.decide(policy_in)
        if decision.decision != "allow" and self.s.mode != "off":
            self.record(call, decision, forwarded=False, status=403, event="approval", **fields)
            if any(r.startswith("relay rate limit") for r in decision.reasons):
                self.alert("relay_rate_limit", decision.reasons[0], incident=approval.incident_id,
                           approval_id=approval.id, approver=approver["id"])
            return JSONResponse({"error": "; ".join(decision.reasons), "reasons": decision.reasons,
                                 "approval": approval.public()}, status_code=403)
        names = {"decided_by_name": approver.get("name"), "approved_via": approver["via"],
                 "slack_display_name": display_name}
        if verb == "deny":
            message = f"denied by {approver.get('name') or approver['id']}: {(reason or 'no reason given')[:500]}"
            self.approvals.finish(approval, "denied", message, decided_by=approver["id"], decided_at=self.clock(), **names)
            self.record(call, Decision.deny(message, risk=approval.risk), forwarded=False, status=200, event="approval",
                        denied_by=approver["id"], **fields)
            return JSONResponse(approval.public())
        approval.decided_by, approval.decided_at = approver["id"], self.clock()
        for name, value in names.items():
            setattr(approval, name, value)
        if not self.approvals.begin(approval):  # on disk: pending -> executing, exactly once
            return JSONResponse({"error": f"the approval is {approval.status}"}, status_code=409)
        approved_in = telemetry.traceparent(call.span) if call.span is not None else None
        self.record(call, Decision("allow", decision.reasons, approval.risk), forwarded=False, status=200,
                    event="approval", approved_by=approver["id"], **fields)
        try:
            await self.execute(approval, approver["id"], approved_in)
        except BaseException:  # a bug or a cancelled request: whether it reached Kubernetes is unknown
            if approval.status == "executing":
                self.approvals.finish(approval, "unknown", "sending this change failed unexpectedly; it was not "
                                      "sent again. Check the cluster.")
                self.alert("approval_interrupted", f"approval {approval.id} failed while executing; outcome unknown",
                           incident=approval.incident_id, approval_id=approval.id)
            raise
        return JSONResponse(approval.public(), status_code=200 if approval.status == "executed" else 409)

    # ----- the Slack approvals bot (identity "approval-relay"): three endpoints, nothing else -----

    def relay(self, request: Request, call: Call) -> Principal:
        call.principal = self.authenticate(request)
        if call.principal.kind != "relay":
            raise Rejected(403, "only the approval relay may use /relay endpoints", -32003)
        return call.principal

    async def relay_list(self, request: Request) -> Response:
        """GET /relay/approvals: pending approvals and the recent final ones, as Slack shows them."""
        call = Call("relay", "/relay/approvals", method="GET")
        try:
            self.relay(request, call)
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="relay")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        risks = tuple(self.relay_confirm_risks)
        return JSONResponse({"approvals": [a.relay_view(risks) for a in self.approvals.listing(self.clock())]})

    async def relay_message(self, request: Request) -> Response:
        """POST /relay/approvals/{id}/message {channel, ts, shown_status}: where the bot posted it."""
        call = Call("relay", "/relay/approvals", method="message")
        try:
            self.relay(request, call)
            approval = self.approvals.get(request.path_params["id"], self.clock())
            if approval is None:
                raise Rejected(404, "no such approval")
            payload = json.loads(await self.body(request) or b"{}")
            channel, ts, shown = (payload.get(k) if isinstance(payload, dict) else None
                                  for k in ("channel", "ts", "shown_status"))
            if not (isinstance(channel, str) and SLACK_CHANNEL.fullmatch(channel) and isinstance(ts, str)
                    and SLACK_TS.fullmatch(ts) and shown in (*FINAL_STATUSES, "pending")):
                raise Rejected(400, "send {channel, ts, shown_status} as Slack gave them")
            if approval.slack and (approval.slack.get("channel"), approval.slack.get("ts")) != (channel, ts):
                raise Rejected(409, "this approval was already posted elsewhere")
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="relay")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        except ValueError:
            return JSONResponse({"error": "the body must be JSON"}, status_code=400)
        approval.slack = {"channel": channel, "ts": ts, "shown_status": shown}
        self.approvals.save(approval)
        return JSONResponse({"ok": True})

    async def relay_decide(self, request: Request) -> Response:
        """POST /relay/approvals/{id}/decision {verb, slack_user_id, display_name, review_hash, confirm_text?, reason?}

        The bot only forwards who clicked what. The gateway checks everything again: the allow-list (its
        own), pending and unexpired, review_hash, the typed confirmation, separation of duties, the rate
        limit, then (when it executes) the kill switch and the blast radius."""
        call = Call("approval", "/relay/approvals", method="decision")
        async with self._approving:
            try:
                self.relay(request, call)
                payload = json.loads(await self.body(request) or b"{}")
                if not isinstance(payload, dict):
                    raise Rejected(400, "the body must be a JSON object")
                verb, user = payload.get("verb"), payload.get("slack_user_id")
                call.method = verb if isinstance(verb, str) else "decision"
                if verb not in ("approve", "deny"):
                    raise Rejected(400, "verb must be approve or deny")
                if not isinstance(user, str) or not SLACK_USER.fullmatch(user):
                    raise Rejected(400, "slack_user_id is not a Slack member ID")
                approval = self.pending_approval(request.path_params["id"], call)
                if payload.get("review_hash") != approval.review_hash:
                    raise Rejected(409, "review_hash does not match: the change differs from what Slack showed")
            except Rejected as e:
                self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="approval",
                            approval_id=request.path_params["id"])
                return JSONResponse({"error": e.reason}, status_code=e.status)
            except ValueError:
                return JSONResponse({"error": "the body must be JSON"}, status_code=400)
            entry = self.approvers.slack(user)
            approver = {"via": "slack", "id": f"slack:{user}", "on_allow_list": entry is not None,
                        "human": (entry or {}).get("human"), "max_risk": (entry or {}).get("max_risk", "low"),
                        "name": (entry or {}).get("name")}
            typed = payload.get("confirm_text")
            confirmed = isinstance(typed, str) and typed.strip() == str(approval.args.get("name"))
            display = payload.get("display_name")
            display = display[:80] if isinstance(display, str) else None
            return await self.settle(call, approval, verb, approver, str(payload.get("reason") or "")[:500],
                                     confirmed, display)

    # ----- runtime policy settings (humans only, logged) -----

    async def policy_settings_view(self, request: Request) -> Response:
        """GET /policy/settings: what is in force (data.json defaults, overridden by a human at runtime).
        POST {"separation_of_duties": true|false}: needs the policy role; logged; pushed to OPA."""
        call = Call("admin", "/policy/settings", method=request.method)
        try:
            if request.method == "GET":
                self.human(request, "investigate", call)
                return JSONResponse({"runtime": self.policy_settings(), "policy_version": self.version})
            human = self.human(request, "policy", call)
            payload = json.loads(await self.body(request) or b"{}")
            sod = payload.get("separation_of_duties") if isinstance(payload, dict) else None
            if not isinstance(sod, bool) or set(payload) != {"separation_of_duties"}:
                raise Rejected(400, 'send {"separation_of_duties": true or false}')
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="policy_setting")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        except ValueError:
            return JSONResponse({"error": "the body must be JSON"}, status_code=400)
        before = self.policy_settings().get("separation_of_duties")
        self.store.set("policy_settings", self.policy_settings() | {"separation_of_duties": sod})
        pushed = await self.push_policy_settings()
        what = "on" if sod else "off (solo mode)"
        self.record(call, Decision("allow", [f"separation of duties turned {what} by {human.name}"], "high"),
                    forwarded=False, status=200, event="policy_setting", setting="separation_of_duties",
                    before=before, after=sod, changed_by=human.name, pushed_to_opa=pushed)
        log.warning("separation of duties turned %s by %s", what, human.name)
        return JSONResponse({"runtime": self.policy_settings(), "pushed_to_opa": pushed})

    async def execute(self, approval: Approval, approved_by: str, parent: str | None = None) -> None:
        """The gateway sends the stored request itself, after checking policy again with the approval."""
        agent = Principal("agent", approval.requested_by, frozenset(scopes_for(approval.requested_by, self.route_tools)))
        params = approval.request.get("params") or {}
        call = Call("mcp", approval.route, method="tools/call", tool=approval.tool, args=dict(params.get("arguments") or {}),
                    incident=approval.incident_id, principal=agent, request_id=approval.request.get("id"),
                    body=approval.request)
        self.open_span(call, name=f"gateway execute {approval.tool}", parent=parent or approval.traceparent)
        if call.span is not None:
            call.span.set_attributes(telemetry.attrs(approval_id=approval.id, approved_by=approved_by))
        fields = {"approval_id": approval.id, "requested_by": approval.requested_by, "approved_by": approved_by,
                  "approved_by_name": approval.decided_by_name, "approved_via": approval.approved_via,
                  "executed_by": "gateway"}

        def fail(decision: Decision, status: int, final: str = "failed") -> None:
            self.approvals.finish(approval, final, "; ".join(decision.reasons))
            call.principal = GATEWAY
            self.record(call, decision, forwarded=False, status=status, event="execution", **fields)

        if self.clock() >= approval.expires_at:  # never send a request whose confirm token has expired
            return fail(Decision.deny("the confirm token expired before the approval"), 410, "expired")
        try:
            self.precheck(call)
        except Rejected as e:
            return fail(Decision.deny(e.reason), e.status)
        decision = await self.decide(call, {"approval": {"approved": True, "approved_by": approved_by, "id": approval.id},
                                            "target": {"replicas_before": approval.replicas_before}})
        if decision.decision != "allow" and self.s.mode != "off":
            return fail(decision, 403)
        target = upstream(MCP_UPSTREAMS, approval.route.removeprefix("/mcp/"))
        headers = {"content-type": "application/json", "accept": "application/json, text/event-stream",
                   "mcp-protocol-version": MCP_PROTOCOL_VERSION, "mcp-method": "tools/call", "mcp-name": approval.tool,
                   "x-opsmesh-caller": "gateway", "x-opsmesh-on-behalf-of": approval.requested_by}
        if approval.incident_id:
            headers[INCIDENT_HEADER.lower()] = approval.incident_id
        request = json.loads(json.dumps(approval.request))   # the stored request; only its trace context changes
        meta = (request.get("params") or {}).get("_meta")
        if isinstance(meta, dict):
            self.propagate(call, meta)
        try:
            r = await self.http.post(target, content=json.dumps(request, separators=(",", ":")), headers=headers)
            out = r.json()["result"]
        except (httpx.HTTPError, ValueError, KeyError, TypeError) as e:
            return fail(Decision.deny(f"k8s-mcp could not be reached ({type(e).__name__})"), 502)
        call.principal = GATEWAY
        if out.get("isError"):
            text = " ".join(c.get("text", "") for c in out.get("content", []) if isinstance(c, dict))[:500]
            self.approvals.finish(approval, "failed", f"k8s-mcp refused: {text}")
            self.record(call, Decision("allow", decision.reasons, approval.risk), forwarded=True, status=r.status_code,
                        event="execution", upstream_error=text, **fields)
            return
        result = out.get("structuredContent") or {}
        self.approvals.finish(approval, "executed", f"applied by the gateway after approval by {approved_by}",
                              result=result)
        self.record(call, Decision("allow", decision.reasons, approval.risk), forwarded=True, status=r.status_code,
                    event="execution", applied_write=result.get("target"), **fields)

    async def decisions(self, request: Request) -> Response:
        call = Call("admin", "/decisions", method="GET")
        try:
            self.human(request, "investigate", call)
        except Rejected as e:
            self.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="admin")
            return JSONResponse({"error": e.reason}, status_code=e.status)
        incident = request.query_params.get("incident")
        limit = min(int(request.query_params.get("limit", "1000")), 10_000) if request.query_params.get(
            "limit", "1000").isdigit() else 1000
        records = [r for r in self.log.replay(self.clock() - 24 * 3600) if not incident or r.get("incident_id") == incident]
        return JSONResponse({"decisions": records[-limit:]})

    async def unknown(self, request: Request) -> Response:
        return self.refuse(Call("http", request.url.path, method=request.method),
                           Rejected(404, f"unknown route {request.url.path}", -32601))

    async def health(self, _request: Request) -> Response:
        return JSONResponse({"status": "ok", "mode": self.s.mode, "kill_switch": self.kill.mode(),
                             "policy_version": self.version})

    async def ready(self, _request: Request) -> Response:
        """Ready only when the policy engine answers with a real decision: until then every request
        would be denied, so Kubernetes should send no traffic here (readinessProbe)."""
        if self.s.mode == "off":
            return JSONResponse({"ready": True, "policy": "off"})
        probe = await self.policy.decide({})  # no caller: a loaded policy denies it without an error
        ok = not probe.error
        return JSONResponse({"ready": ok, "policy": "ok" if ok else "; ".join(probe.reasons)}, status_code=200 if ok else 503)

    def routes(self) -> list[Route]:
        return [
            Route("/health", self.health),
            Route("/ready", self.ready),
            Route("/token", self.token, methods=["POST"]),
            Route("/mcp/{route}", self.mcp, methods=["GET", "POST", "DELETE"]),
            Route("/a2a/{agent}/.well-known/agent-card.json", self.a2a_card, methods=["GET"]),
            Route("/a2a/{agent}/", self.a2a, methods=["POST"]),
            Route("/a2a/{agent}", self.a2a, methods=["POST"]),
            Route("/kill-switch", self.kill_switch, methods=["GET", "POST"]),
            Route("/decisions", self.decisions, methods=["GET"]),
            Route("/approvals", self.approvals_list, methods=["GET"]),
            Route("/approvals/{id}", self.approval_get, methods=["GET"]),
            Route("/approvals/{id}/{verb:str}", self.approval_decide, methods=["POST"]),
            Route("/relay/approvals", self.relay_list, methods=["GET"]),
            Route("/relay/approvals/{id}/message", self.relay_message, methods=["POST"]),
            Route("/relay/approvals/{id}/decision", self.relay_decide, methods=["POST"]),
            Route("/policy/settings", self.policy_settings_view, methods=["GET", "POST"]),
            Route("/pins", self.pins_view, methods=["GET"]),
            Route("/pins/{route}", self.repin, methods=["POST"]),
        ]

    def app(self) -> Starlette:
        catch_all = Route("/{path:path}", self.unknown, methods=["GET", "POST", "PUT", "PATCH", "DELETE"])

        @asynccontextmanager
        async def lifespan(_app):
            yield
            self.close()   # signs the tail of the decision log on a clean shutdown (SIGTERM included)

        return Starlette(routes=[*self.routes(), *self.dashboard.routes(), catch_all], lifespan=lifespan)
