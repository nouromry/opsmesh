"""Pending approvals, and the dry-runs they are built from.

A write is applied in two steps (k8s-mcp): a dry-run returns a diff and a confirm_token, then the
same call with the token applies exactly that change. The gateway remembers every dry-run it
relays. When the remediation agent sends the second call, the policy says require_approval, and
the gateway stores that exact request as a pending approval instead of forwarding it:

    {id, incident_id, requested_by, tool, args, args_hash, diff (from the dry-run), risk, reasons, expires_at}

The approval is bound to the exact arguments and the confirm token's hash: approving it sends the
stored request and nothing else. It expires no later than the confirm token.

Approvals and dry-runs are kept in SQLite (gateway/store.py), so a pending approval survives a
gateway restart. Executing one is a single conditional step, pending -> executing, so two approvers
(or two gateway processes) can never both send it. If the gateway stops while an approval is
executing, the restarted gateway marks it "unknown" and raises an alert: it is never sent again,
because nobody can tell whether the first attempt reached Kubernetes. A human checks the cluster.
The stored request holds the confirm token; it is cleared as soon as the approval is final.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from gateway.decisions import now_iso
from gateway.store import Store

FINAL = ("executed", "denied", "expired", "failed", "unknown")
KEEP_FINAL_S = 24 * 3600  # final approvals older than this are not loaded on start (they stay on disk)


def _sha(value: Any) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _number(value: Any) -> Any:
    # JSON through A2A can turn 2 into 2.0; k8s-mcp reads both as the integer 2, and so does the hash.
    return int(value) if isinstance(value, float) and value.is_integer() else value


def normalized_args(args: dict[str, Any]) -> dict[str, Any]:
    """The arguments of a write as k8s-mcp reads them: namespace defaults to shop, None means unset."""
    return {"namespace": "shop"} | {k: _number(v) for k, v in args.items() if k != "confirm_token" and v is not None}


def args_hash(route: str, tool: str, args: dict[str, Any]) -> str:
    """What a human approves: this route, this tool, these arguments."""
    return _sha({"route": route, "tool": tool, "args": normalized_args(args)})


def token_hash(token: str) -> str:
    return _sha(token)


@dataclass
class DryRun:
    agent: str
    route: str
    tool: str
    args_hash: str
    diff: list[dict[str, Any]]
    expires_at: float
    incident_id: str | None

    @property
    def replicas_before(self) -> int | None:
        return next((d.get("before") for d in self.diff if d.get("field") == "replicas"), None)


@dataclass
class Approval:
    id: str
    incident_id: str | None
    requested_by: str
    route: str
    tool: str
    args: dict[str, Any]
    args_hash: str
    token_hash: str
    diff: list[dict[str, Any]]
    risk: str
    reasons: list[str]
    created_at: float
    expires_at: float
    replicas_before: int | None = None
    status: str = "pending"  # pending | executing | executed | denied | expired | failed | unknown
    decided_by: str | None = None
    decided_at: float | None = None
    message: str = ""
    result: dict[str, Any] | None = None
    request: dict[str, Any] = field(default_factory=dict, repr=False)  # with the confirm token; never shown
    started_by: str | None = None       # the human who started the incident (separation of duties)
    approved_via: str | None = None     # "cli" or "slack"
    decided_by_name: str | None = None  # from the gateway's allow-list for Slack users
    slack_display_name: str | None = None   # as the relay reported it (not trusted, only recorded)
    slack: dict[str, Any] | None = None     # where the bot posted it: {channel, ts, shown_status}
    traceparent: str | None = None          # W3C trace context of the held call: approval and execution join it

    @property
    def trace_id(self) -> str | None:
        parts = (self.traceparent or "").split("-")
        return parts[1] if len(parts) == 4 and len(parts[1]) == 32 else None

    @property
    def target(self) -> str:
        return f"{normalized_args(self.args).get('namespace')}/{self.args.get('name')}"

    @property
    def review_hash(self) -> str:
        """What a Slack approver saw: this approval, this tool, these arguments, this diff."""
        return _sha({"id": self.id, "route": self.route, "tool": self.tool, "args": normalized_args(self.args),
                     "diff": self.diff})

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id, "status": self.status, "incident_id": self.incident_id, "requested_by": self.requested_by,
            "route": self.route, "tool": self.tool, "args": normalized_args(self.args), "args_hash": self.args_hash,
            "diff": self.diff, "risk": self.risk, "reasons": self.reasons, "created_at": now_iso(self.created_at),
            "expires_at": now_iso(self.expires_at), "decided_by": self.decided_by,
            "decided_at": now_iso(self.decided_at) if self.decided_at else None, "message": self.message,
            "result": self.result, "started_by": self.started_by, "approved_via": self.approved_via,
            "decided_by_name": self.decided_by_name, "review_hash": self.review_hash, "trace_id": self.trace_id,
        }

    def relay_view(self, confirm_risks: tuple[str, ...] = ("high",)) -> dict[str, Any]:
        """Only what the Slack message shows, plus review_hash. Never the stored request, the
        confirm token or its hash: the bot cannot replay or rebuild the change."""
        return {
            "id": self.id, "status": self.status, "incident_id": self.incident_id, "requested_by": self.requested_by,
            "tool": self.tool, "target": self.target, "args": normalized_args(self.args), "risk": self.risk,
            "reasons": self.reasons, "diff": self.diff, "created_at": now_iso(self.created_at),
            "expires_at": now_iso(self.expires_at), "review_hash": self.review_hash,
            "confirm_required": self.risk in confirm_risks, "confirm_text": self.args.get("name"),
            "decided_by": self.decided_by, "decided_by_name": self.decided_by_name, "message": self.message,
            "result": {k: self.result.get(k) for k in ("target", "mode", "summary") if k in self.result}
            if self.result else None,
            "slack": self.slack,
        }


class Approvals:
    def __init__(self, store: Store | None = None, now: float = 0.0) -> None:
        self.store = store or Store(None)
        self.items: dict[str, Approval] = {}
        fields = {f.name for f in dataclasses.fields(Approval)}
        for data in self.store.approvals(now - KEEP_FINAL_S):
            approval = Approval(**{k: v for k, v in data.items() if k in fields})
            self.items[approval.id] = approval

    def interrupted(self) -> list[Approval]:
        """Approvals that were executing when the gateway stopped."""
        return [a for a in self.items.values() if a.status == "executing"]

    def remember_dry_run(self, token: str, run: DryRun, now: float) -> None:
        self.store.put_dry_run(token_hash(token), run.expires_at, dataclasses.asdict(run), now)

    def dry_run_for(self, token: str) -> DryRun | None:
        data = self.store.dry_run(token_hash(token))
        return DryRun(**data) if data else None

    def create(self, *, incident_id: str | None, agent: str, route: str, tool: str, args: dict[str, Any],
               token: str, dry: DryRun, risk: str, reasons: list[str], request: dict[str, Any], now: float,
               ttl_s: int, started_by: str | None = None, traceparent: str | None = None) -> Approval:
        approval = Approval(
            id=f"apr-{uuid.uuid4().hex[:12]}", incident_id=incident_id, requested_by=agent, route=route, tool=tool,
            args={k: v for k, v in args.items() if k != "confirm_token"}, args_hash=dry.args_hash,
            token_hash=token_hash(token), diff=dry.diff, risk=risk, reasons=reasons, created_at=now,
            expires_at=min(dry.expires_at, now + ttl_s), replicas_before=dry.replicas_before, request=request,
            started_by=started_by, traceparent=traceparent,
        )
        self.items[approval.id] = approval
        self.save(approval)
        return approval

    def save(self, approval: Approval) -> None:
        if approval.status in FINAL:
            approval.request = {}  # the confirm token is not needed any more: do not keep it on disk
        self.store.put_approval(approval.id, approval.status, approval.incident_id, approval.created_at,
                                dataclasses.asdict(approval))

    def begin(self, approval: Approval) -> bool:
        """pending -> executing, on disk first. False if someone else got there first."""
        data = dataclasses.asdict(approval) | {"status": "executing"}
        if not self.store.transition(approval.id, "pending", "executing", data):
            return False
        approval.status = "executing"
        return True

    def finish(self, approval: Approval, status: str, message: str, **changes: Any) -> None:
        approval.status, approval.message = status, message
        for name, value in changes.items():
            setattr(approval, name, value)
        self.save(approval)

    def get(self, approval_id: str, now: float) -> Approval | None:
        self.expire(now)
        return self.items.get(approval_id)

    def listing(self, now: float, status: str | None = None) -> list[Approval]:
        self.expire(now)
        return [a for a in self.items.values() if status is None or a.status == status]

    def expire(self, now: float) -> None:
        for a in self.items.values():
            if a.status == "pending" and now >= a.expires_at:
                self.finish(a, "expired", "nobody approved it before it expired", decided_at=a.expires_at)
