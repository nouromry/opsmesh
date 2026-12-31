"""The read-only dashboard: GET /api/* for a viewer token, and the static export at /dashboard/.

Read-only on purpose. Approving, the kill switch and policy settings stay in Slack and the CLI, where each
action is one short-lived request signed by a named human (or relayed for an allow-listed Slack user) and
checked by the policy. A browser tab is a weaker place for that power: an 8-hour token in session storage,
open for hours, one cross-site scripting bug away from a stolen session. So the viewer token can only read,
and the dashboard has no button that changes anything.

    python scripts/dashboard.py        # mints a viewer token (8 h at most) and prints the dashboard URL

Refused reads are logged (event "dashboard"); successful reads are not: the dashboard polls.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any

from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, RedirectResponse, Response
from starlette.routing import Mount, Route
from starlette.staticfiles import StaticFiles
from starlette.types import Receive, Scope, Send

from agents.common.schema import RootCauseReport
from gateway.decisions import now_iso, parse_time
from gateway.policy import Decision

if TYPE_CHECKING:
    from gateway.app import Call, Gateway

log = logging.getLogger("opsmesh.dashboard")

NO_STORE = {"cache-control": "no-store", "x-content-type-options": "nosniff"}
WINDOW_S = 7 * 24 * 3600          # how far back the dashboard looks
MAX_REPORT_BYTES = 512 * 1024      # a report bigger than this is not kept
MAX_DECISIONS = 2000
FILTERS = ("incident", "agent", "decision", "risk", "tool", "event")
_INLINE_SCRIPT = re.compile(rb"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.S | re.I)


# ---------- the commander's report, kept for the dashboard ----------

def incident_outcome(content: bytes, incident_id: str) -> tuple[str, dict[str, Any]] | None:
    """What the commander answered a human for this incident: ("reported", report) or ("failed", error).
    Agent output: checked against the report schema, shown as text, never used for a decision."""
    if len(content) > MAX_REPORT_BYTES:
        return None
    try:
        task = json.loads(content)["result"]["task"]
        state = task["status"]["state"]
        if state == "TASK_STATE_COMPLETED":
            parts = [p for a in task.get("artifacts") or [] for p in a.get("parts") or []]
            (data,) = [p["data"] for p in parts if isinstance(p.get("data"), dict) and "stats" in p["data"]]
            report = RootCauseReport.model_validate(data)
            if report.incident_id != incident_id:
                return None
            return "reported", report.model_dump(mode="json")
        message = task["status"].get("message") or {}
        parts = message.get("parts") or []
        detail = next((p["data"] for p in parts if isinstance(p.get("data"), dict)), {})
        text = " ".join(p.get("text", "") for p in parts if isinstance(p.get("text"), str))
        return "failed", {"error": str(detail.get("error", "unknown"))[:80], "message": text[:500],
                          "llm_calls": detail.get("llm_calls") if isinstance(detail.get("llm_calls"), int) else None,
                          "state": str(state)[:40]}
    except (ValueError, KeyError, TypeError, ValidationError):
        return None


# ---------- static files, with a CSP that allows only this build's own scripts ----------

def build_csp(root: Path) -> str:
    """script-src 'self' plus the hash of every inline script in the export (Next.js inlines its page data)."""
    hashes = set()
    for page in root.rglob("*.html"):
        for m in _INLINE_SCRIPT.finditer(page.read_bytes()):
            if b"src=" in m["attrs"].lower():
                continue
            digest = base64.b64encode(hashlib.sha256(m["body"]).digest()).decode()
            hashes.add(f"'sha256-{digest}'")
    return "; ".join([
        "default-src 'none'", f"script-src 'self' {' '.join(sorted(hashes))}".rstrip(), "style-src 'self'",
        "img-src 'self' data:", "font-src 'self'", "connect-src 'self'", "manifest-src 'self'",
        "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'",
    ])


class SecuredStatic:
    """StaticFiles plus security headers on every answer."""

    def __init__(self, root: Path):
        self.files = StaticFiles(directory=root, html=True)
        self.headers = [
            (b"content-security-policy", build_csp(root).encode()),
            (b"x-content-type-options", b"nosniff"),
            (b"referrer-policy", b"no-referrer"),
            (b"x-frame-options", b"DENY"),
            (b"cross-origin-opener-policy", b"same-origin"),
            (b"cache-control", b"no-cache"),
        ]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async def secured(message: dict[str, Any]) -> None:
            if message["type"] == "http.response.start":
                names = {h[0] for h in self.headers}
                message["headers"] = [h for h in message.get("headers", []) if h[0].lower() not in names] + self.headers
            await send(message)
        await self.files(scope, receive, secured)


# ---------- the API ----------

class Dashboard:
    def __init__(self, gateway: Gateway):
        self.gw = gateway
        self._audit: tuple[tuple, dict[str, Any]] | None = None

    def routes(self) -> list:
        routes = [
            Route("/api/overview", self.overview, methods=["GET"]),
            Route("/api/incidents", self.incidents, methods=["GET"]),
            Route("/api/incidents/{id}", self.incident, methods=["GET"]),
            Route("/api/decisions", self.decisions, methods=["GET"]),
            Route("/api/approvals", self.approvals, methods=["GET"]),
            Route("/api/approvals/{id}", self.approval, methods=["GET"]),
            Route("/api/audit", self.audit, methods=["GET"]),
            Route("/api/alerts", self.alerts, methods=["GET"]),
        ]
        root = self.gw.s.dashboard_dir
        if root is not None and (root / "index.html").is_file():
            routes += [Route("/dashboard", lambda _r: RedirectResponse("/dashboard/", status_code=308)),
                       Mount("/dashboard", app=SecuredStatic(root))]
        else:
            log.info("no dashboard build at %s: /dashboard/ is off, /api/* still works", root)
        return routes

    # ----- shared -----

    def viewer(self, request: Request) -> Response | None:
        """None when the caller holds a viewer (or full human) token; else the refusal, logged."""
        from gateway.app import Call, Rejected
        call = Call("admin", request.url.path, method="GET")
        try:
            self.gw.human(request, "viewer", call)
        except Rejected as e:
            self.gw.record(call, Decision.deny(e.reason), forwarded=False, status=e.status, event="dashboard")
            return JSONResponse({"error": e.reason}, status_code=e.status, headers=NO_STORE)
        return None

    @staticmethod
    def ok(data: Any) -> JSONResponse:
        return JSONResponse(data, headers=NO_STORE)

    def records(self) -> list[dict[str, Any]]:
        return list(self.gw.log.replay(self.gw.clock() - WINDOW_S))

    def policy_defaults(self) -> dict[str, Any]:
        try:
            data = json.loads((self.gw.s.policy_dir / "data.json").read_text(encoding="utf-8"))
            return dict(data["governance"]["approvals"])
        except (OSError, ValueError, KeyError, TypeError):
            return {}

    def audit_summary(self) -> dict[str, Any]:
        """Verifies the chain and its checkpoints; cached until either file changes."""
        files = [p for p in (self.gw.log.path, self.gw.log.checkpoints_path) if p]
        key = tuple((p.stat().st_size, p.stat().st_mtime_ns) if p.exists() else None for p in files)
        if self._audit and self._audit[0] == key:
            return self._audit[1]
        head = self.gw.store.get("audit_head")
        report = self.gw.audit_report([head] if head else None)
        summary = {
            "ok": not [p for p in report.problems if p.kind != "unsigned"], "lines": report.lines,
            "last_seq": report.last_seq, "verified_seq": report.verified_seq, "checkpoints": report.checkpoints,
            "unsigned_tail": report.unsigned_tail,
            "last_checkpoint": {k: report.last_checkpoint.get(k) for k in ("seq", "hash", "time")}
            if report.last_checkpoint else None,
            "problems": [{"line": p.line, "seq": p.seq, "kind": p.kind, "detail": p.detail} for p in report.problems[:20]],
            "checked_at": now_iso(self.gw.clock()),
        }
        self._audit = (key, summary)
        return summary

    def alert_list(self, records: list[dict[str, Any]] | None = None) -> list[dict[str, Any]]:
        out = [{"time": r.get("time"), "kind": r.get("alert") or r.get("event"), "message": "; ".join(r.get("reasons") or []),
                "incident_id": r.get("incident_id"), "approval_id": r.get("approval_id"), "seq": r.get("seq")}
               for r in (records if records is not None else self.records()) if r.get("event") == "alert" or r.get("alert")]
        for a in self.gw.approvals.listing(self.gw.clock(), "unknown"):
            out.append({"time": now_iso(a.decided_at or a.created_at), "kind": "approval_unknown",
                        "message": f"approval {a.id} ({a.tool} on {a.target}) was executing when the gateway stopped: "
                                   "whether it reached Kubernetes is unknown. Check the cluster.",
                        "incident_id": a.incident_id, "approval_id": a.id, "seq": None})
        return sorted(out, key=lambda x: x["time"] or "", reverse=True)

    # ----- endpoints -----

    async def overview(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        gw, now = self.gw, self.gw.clock()
        defaults, runtime = self.policy_defaults(), gw.policy_settings()
        sod = runtime.get("separation_of_duties", defaults.get("separation_of_duties", True))
        return self.ok({
            "time": now_iso(now), "governance_mode": gw.s.mode, "policy_version": gw.version,
            "kill_switch": {"mode": gw.kill.mode(), "api": gw.kill.api_mode, "file": gw.kill.file_mode()},
            "separation_of_duties": {"enabled": sod, "source": "runtime" if "separation_of_duties" in runtime else "data.json",
                                     "risks": defaults.get("separation_of_duties_risks")},
            "relay_max_per_hour": defaults.get("relay_max_per_hour"),
            "pending_approvals": len(gw.approvals.listing(now, "pending")),
            "alerts": len(self.alert_list()), "audit": self.audit_summary(), "trace_ui_url": gw.s.trace_ui_url,
        })

    async def incidents(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        gw = self.gw
        records = self.records()
        approvals = gw.approvals.listing(gw.clock())
        started = {i["id"]: i for i in gw.store.incidents(gw.clock() - WINDOW_S)}
        ids = set(started) | {r["incident_id"] for r in records if r.get("incident_id")}
        rows = [self.incident_row(i, started.get(i), records, approvals) for i in ids]
        return self.ok({"incidents": sorted(rows, key=lambda r: r["started_at"] or "", reverse=True)})

    def incident_row(self, incident_id: str, started: dict | None, records: list[dict], approvals: list) -> dict[str, Any]:
        mine = [r for r in records if r.get("incident_id") == incident_id]
        report = self.gw.store.report(incident_id) or {}
        stats = report.get("stats") or {}
        held = [a for a in approvals if a.incident_id == incident_id]
        if any(a.status == "pending" for a in held):
            status = "awaiting approval"
        elif any(a.status == "executed" for a in held):
            status = "change executed"
        elif report.get("status") == "reported":
            status = "reported"
        elif report.get("status") == "failed":
            status = "failed"
        else:
            status = "investigating" if started else "seen"
        first = started["started_at"] if started else (parse_time(mine[0]["time"]) if mine else None)
        return {
            "id": incident_id, "status": status, "started_by": (started or {}).get("started_by"),
            "started_at": now_iso(first) if first else None,
            "finished_at": now_iso(report["finished_at"]) if report.get("finished_at") else None,
            "root_cause_service": report.get("root_cause_service"), "root_cause": report.get("root_cause"),
            "confidence": report.get("confidence"), "model": stats.get("model"), "llm_calls": stats.get("llm_calls"),
            "tool_calls": stats.get("tool_calls"), "tokens": stats.get("tokens"), "duration_s": stats.get("duration_s"),
            "error": report.get("error"), "decisions": len(mine),
            "denied": sum(1 for r in mine if r.get("blocked")),
            "approvals": [{"id": a.id, "status": a.status, "risk": a.risk, "tool": a.tool} for a in held],
            "trace_id": next((r["trace_id"] for r in mine if r.get("trace_id")), None),
        }

    async def incident(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        gw, incident_id = self.gw, request.path_params["id"]
        records = self.records()
        mine = [r for r in records if r.get("incident_id") == incident_id]
        started = next((i for i in gw.store.incidents(0) if i["id"] == incident_id), None)
        report = gw.store.report(incident_id)
        if not mine and started is None and report is None:
            return JSONResponse({"error": "no such incident"}, status_code=404, headers=NO_STORE)
        approvals = gw.approvals.listing(gw.clock())
        return self.ok({
            "incident": self.incident_row(incident_id, started, records, approvals),
            "report": report, "report_source": "incident-commander (agent output, schema-checked, not verified)",
            "decisions": mine[-MAX_DECISIONS:],
            "approvals": [a.public() for a in approvals if a.incident_id == incident_id],
            "trace_ids": sorted({r["trace_id"] for r in mine if r.get("trace_id")}),
        })

    async def decisions(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        q = request.query_params
        records = self.records()
        facets = {k: sorted({str(r.get(k)) for r in records if r.get(k) is not None})
                  for k in ("agent", "decision", "risk", "tool", "event")}
        wanted = {k: q[k] for k in FILTERS if q.get(k)}
        hits = [r for r in records if all(str(r.get(k)) == v for k, v in wanted.items())]
        limit = int(q["limit"]) if q.get("limit", "").isdigit() else 200
        return self.ok({"decisions": hits[::-1][:min(limit, MAX_DECISIONS)], "total": len(hits), "facets": facets,
                        "filters": wanted})

    async def approvals(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        status = request.query_params.get("status") or None
        items = sorted(self.gw.approvals.listing(self.gw.clock(), status), key=lambda a: a.created_at, reverse=True)
        return self.ok({"approvals": [a.public() for a in items]})

    async def approval(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        a = self.gw.approvals.get(request.path_params["id"], self.gw.clock())
        if a is None:
            return JSONResponse({"error": "no such approval"}, status_code=404, headers=NO_STORE)
        return self.ok(a.public())

    async def audit(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        return self.ok(self.audit_summary())

    async def alerts(self, request: Request) -> Response:
        if (refused := self.viewer(request)) is not None:
            return refused
        return self.ok({"alerts": self.alert_list()})


def record_outcome(gateway: Gateway, call: Call, content: bytes) -> None:
    """After a human's SendMessage to the commander: keep its answer for the dashboard."""
    if call.incident is None:
        return
    outcome = incident_outcome(content, call.incident)
    if outcome is None:
        log.warning("the commander's answer for %s was not a readable report; not kept", call.incident)
        return
    status, data = outcome
    gateway.store.put_report(call.incident, status, data, gateway.clock())
