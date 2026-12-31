"""Ask the incident-commander to investigate, through the governance gateway, and print its report.

    python scripts/investigate.py
    python scripts/investigate.py "HighErrorRate is firing on frontend" --window 5
    python scripts/investigate.py --json > report.json
    python scripts/investigate.py --apply      # Kubernetes: wait for a human to approve the proposed change

Every call goes to the gateway (OPSMESH_GATEWAY, default http://localhost:8300) with your own human
credential: a short token signed with .keys/humans/$OPSMESH_HUMAN.pem (scripts/keys.py makes it).

--apply does not apply anything by itself. The gateway already holds the proposed change as a pending
approval; this waits until a human approves or denies it (scripts/approve.py, in another terminal or
by someone else) or until it expires, then prints what happened.

Exit codes: 0 report printed, 1 investigation failed, 2 LLM rate limit reached, 3 the change was not applied.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # runs without `pip install -e .`

from agents.common import telemetry  # noqa: E402
from agents.common.a2a import AgentReply, call_agent, discover  # noqa: E402
from agents.common.auth import AuthHook, CredentialError, HumanAuth  # noqa: E402
from agents.common.errors import RATE_LIMITED, AgentError  # noqa: E402
from agents.common.schema import ActionPlan  # noqa: E402

GATEWAY_URL = os.getenv("OPSMESH_GATEWAY", "http://localhost:8300").rstrip("/")
COMMANDER_URL = f"{GATEWAY_URL}/a2a/incident-commander/"
DEFAULT_ALERT = "Users report problems with the shop. Find the root cause."
FINAL = ("executed", "denied", "expired", "failed", "unknown")


def new_incident_id() -> str:
    return f"inc-{datetime.now(timezone.utc):%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:4]}"


async def investigate(
    alert: str = DEFAULT_ALERT, window_minutes: int = 10, url: str = COMMANDER_URL, timeout_s: float = 900,
    auth: AuthHook | None = None, incident_id: str | None = None,
) -> AgentReply:
    incident_id = incident_id or new_incident_id()
    payload = {"alert": alert, "window_minutes": window_minutes, "incident_id": incident_id}
    human = getattr(auth, "human", None)
    # The root of the incident's trace: everything below (agents, LLM calls, gateway decisions, MCP tools,
    # the approval and the execution) shares its trace id.
    with telemetry.span("investigate", kind=telemetry.SpanKind.CLIENT, incident_id=incident_id, human=human) as s:
        async with httpx.AsyncClient() as http:
            card = await discover(http, url, auth, incident_id)
            reply = await call_agent(http, card, payload, timeout_s, auth, incident_id)
        service = reply.data.get("root_cause_service")  # a service name; the root-cause sentence may quote logs
        s.set_attributes(telemetry.attrs(root_cause_service=service if isinstance(service, str) else None))
        return reply


async def wait_for_approval(approval_id: str, auth: HumanAuth, gateway: str = GATEWAY_URL, poll_s: float = 3,
                            transport: httpx.AsyncBaseTransport | None = None,
                            show: Any = None) -> dict[str, Any]:
    """Polls the gateway until the approval is final (executed, denied, expired, failed or unknown)."""
    seen = None
    async with httpx.AsyncClient(transport=transport, timeout=15) as http:
        while True:
            r = await http.get(f"{gateway}/approvals/{approval_id}", headers=auth.bearer())
            if r.status_code == 404:
                return {"id": approval_id, "status": "lost", "message": r.json().get("error", "not found")}
            r.raise_for_status()
            approval = r.json()
            if approval["status"] in FINAL:
                return approval
            if show and approval["status"] != seen:
                show(approval)
                seen = approval["status"]
            await asyncio.sleep(poll_s)


def follow_approval(data: dict, auth: HumanAuth, gateway: str = GATEWAY_URL, poll_s: float = 3) -> int:
    raw = data.get("action_plan")
    plan = ActionPlan.model_validate(raw) if raw else None
    if plan is None or plan.status != "proposed":
        print(f"\nNothing to approve. {plan.reason if plan else 'No change was proposed.'}")
        return 0
    ticket = plan.approval
    if ticket is None or ticket.status != "pending" or not ticket.approval_id:
        status = ticket.status if ticket else "not_requested"
        print(f"\nNo pending approval ({status}). {ticket.message if ticket else ''}".rstrip())
        return 0 if status == "applied" else 3
    print("\n" + "=" * 60)
    print(f"Waiting for approval {ticket.approval_id}: {plan.action} on {plan.namespace}/{plan.target} "
          f"(risk {ticket.risk}), until {ticket.expires_at}.")
    print(f"A human with the approve role runs:  python scripts/approve.py show {ticket.approval_id}")
    print(f"                                     python scripts/approve.py approve {ticket.approval_id}")
    print("=" * 60, flush=True)
    started = time.monotonic()
    try:
        result = asyncio.run(wait_for_approval(ticket.approval_id, auth, gateway, poll_s))
    except (httpx.HTTPError, CredentialError) as e:
        print(f"Could not follow the approval: {e}", file=sys.stderr)
        return 1
    print(f"\n{result['status'].upper()} after {time.monotonic() - started:.0f}s: {result.get('message', '')}")
    for d in (result.get("result") or {}).get("diff", []):
        print(f"  {d.get('field')}: {d.get('before')} -> {d.get('after')}")
    return 0 if result["status"] == "executed" else 3


def main() -> int:
    p = argparse.ArgumentParser(description="Investigate an incident with the OpsMesh agents.")
    p.add_argument("alert", nargs="?", default=DEFAULT_ALERT, help="alert text or question")
    p.add_argument("--window", type=int, default=10, metavar="MIN", help="how many minutes to look back (1-60)")
    p.add_argument("--url", default=COMMANDER_URL, help="the commander, through the gateway (default: %(default)s)")
    p.add_argument("--gateway", default=GATEWAY_URL, help="for --apply (default: %(default)s)")
    p.add_argument("--timeout", type=float, default=900, metavar="S")
    p.add_argument("--incident", help="incident id (default: a new one)")
    p.add_argument("--json", action="store_true", help="print the JSON report instead of Markdown")
    p.add_argument("--apply", action="store_true",
                   help="after the report, wait until a human approves or denies the proposed change")
    args = p.parse_args()

    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to a legacy code page
    try:
        auth = HumanAuth.from_keys()
    except CredentialError as e:
        print(f"{e}\nCreate your key with: python scripts/keys.py --dir .keys", file=sys.stderr)
        return 1
    incident = args.incident or new_incident_id()
    print(f"Investigating {incident} via {args.url} as {auth.human} ...", file=sys.stderr)
    tracing = telemetry.setup("investigate")
    try:
        reply = asyncio.run(investigate(args.alert, args.window, args.url, args.timeout, auth, incident))
    except AgentError as e:
        print(f"Investigation failed ({e.code}): {e.message}\nLLM calls used: {e.llm_calls}", file=sys.stderr)
        return 2 if e.code == RATE_LIMITED else 1
    finally:
        if tracing:
            telemetry.flush()
    print(json.dumps(reply.data, indent=2, ensure_ascii=False) if args.json else reply.markdown, flush=True)
    return follow_approval(reply.data, auth, args.gateway) if args.apply else 0


if __name__ == "__main__":
    sys.exit(main())
