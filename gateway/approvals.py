"""Pending approvals, and the dry-runs they are built from.

A write is applied in two steps (k8s-mcp): a dry-run returns a diff and a confirm_token, then the
same call with the token applies exactly that change. The gateway remembers every dry-run it
relays. When the remediation agent sends the second call, the policy says require_approval, and
the gateway stores that exact request as a pending approval instead of forwarding it:

    {id, incident_id, requested_by, tool, args, args_hash, diff (from the dry-run), risk, reasons, expires_at}

The approval is bound to the exact arguments and the confirm token's hash: approving it sends the
stored request and nothing else. It expires no later than the confirm token. Pending approvals live
in memory only; a gateway restart drops them, and the agent has to plan again.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass, field
from typing import Any

from gateway.decisions import now_iso

FINAL = ("executed", "denied", "expired", "failed")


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
    status: str = "pending"  # pending | executed | denied | expired | failed
    decided_by: str | None = None
    decided_at: float | None = None
    message: str = ""
    result: dict[str, Any] | None = None
    request: dict[str, Any] = field(default_factory=dict, repr=False)  # with the confirm token; never shown

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id, "status": self.status, "incident_id": self.incident_id, "requested_by": self.requested_by,
            "route": self.route, "tool": self.tool, "args": normalized_args(self.args), "args_hash": self.args_hash,
            "diff": self.diff, "risk": self.risk, "reasons": self.reasons, "created_at": now_iso(self.created_at),
            "expires_at": now_iso(self.expires_at), "decided_by": self.decided_by,
            "decided_at": now_iso(self.decided_at) if self.decided_at else None, "message": self.message,
            "result": self.result,
        }


class Approvals:
    def __init__(self) -> None:
        self.items: dict[str, Approval] = {}
        self.dry_runs: dict[str, DryRun] = {}  # confirm token hash -> what that token was issued for

    def remember_dry_run(self, token: str, run: DryRun, now: float) -> None:
        self.dry_runs = {h: d for h, d in self.dry_runs.items() if d.expires_at > now}
        self.dry_runs[token_hash(token)] = run

    def dry_run_for(self, token: str) -> DryRun | None:
        return self.dry_runs.get(token_hash(token))

    def create(self, *, incident_id: str | None, agent: str, route: str, tool: str, args: dict[str, Any],
               token: str, dry: DryRun, risk: str, reasons: list[str], request: dict[str, Any], now: float,
               ttl_s: int) -> Approval:
        approval = Approval(
            id=f"apr-{uuid.uuid4().hex[:12]}", incident_id=incident_id, requested_by=agent, route=route, tool=tool,
            args={k: v for k, v in args.items() if k != "confirm_token"}, args_hash=dry.args_hash,
            token_hash=token_hash(token), diff=dry.diff, risk=risk, reasons=reasons, created_at=now,
            expires_at=min(dry.expires_at, now + ttl_s), replicas_before=dry.replicas_before, request=request,
        )
        self.items[approval.id] = approval
        return approval

    def get(self, approval_id: str, now: float) -> Approval | None:
        self.expire(now)
        return self.items.get(approval_id)

    def listing(self, now: float, status: str | None = None) -> list[Approval]:
        self.expire(now)
        return [a for a in self.items.values() if status is None or a.status == status]

    def expire(self, now: float) -> None:
        for a in self.items.values():
            if a.status == "pending" and now >= a.expires_at:
                a.status, a.decided_at, a.message = "expired", a.expires_at, "nobody approved it before it expired"
