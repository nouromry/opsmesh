"""Review and decide pending approvals, and work the kill switch, as a human, through the gateway.

    python scripts/approve.py list                     # pending approvals (--all for every status)
    python scripts/approve.py show apr-1234abcd        # the exact change, its diff, risk and reasons
    python scripts/approve.py approve apr-1234abcd     # shows it, asks for "approve", then approves
    python scripts/approve.py deny apr-1234abcd --reason "not during the sale"
    python scripts/approve.py kill-switch              # current mode
    python scripts/approve.py kill-switch read-only    # or stop, or off
    python scripts/approve.py decisions --incident inc-20261223-101500-ab12   # the decision log, as JSON lines
    python scripts/approve.py separation-of-duties off # solo demo: the starter may approve high risk (logged)
    python scripts/approve.py separation-of-duties     # current setting

Signs every request with your own key (.keys/humans/$OPSMESH_HUMAN.pem, default operator).
Approving sends the args_hash you were shown: if the pending request differs in any way from what
you reviewed, the gateway refuses. The gateway then sends that exact request itself; neither you
nor the agent touch the confirm token. Agent tokens are refused on every endpoint used here.

Exit codes: 0 done, 1 refused or failed, 2 not confirmed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # runs without `pip install -e .`

from agents.common.auth import CredentialError, HumanAuth  # noqa: E402

GATEWAY_URL = os.getenv("OPSMESH_GATEWAY", "http://localhost:8300").rstrip("/")


class Gateway:
    def __init__(self, auth: HumanAuth, url: str = GATEWAY_URL, transport: httpx.BaseTransport | None = None):
        self.auth, self.url = auth, url.rstrip("/")
        self.http = httpx.Client(transport=transport, timeout=60)

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]]:
        r = self.http.request(method, self.url + path, headers=self.auth.bearer(), json=body)
        try:
            data = r.json()
        except ValueError:
            data = {"error": r.text[:300]}
        return r.status_code, data if isinstance(data, dict) else {"error": "unexpected answer"}


def describe(a: dict[str, Any]) -> str:
    lines = [
        f"{a['id']}  [{a['status']}]  risk {a['risk']}  incident {a.get('incident_id')}",
        f"  requested by {a['requested_by']}: {a['tool']} {json.dumps(a['args'], sort_keys=True)}",
        *[f"  {d.get('field')}: {d.get('before')} -> {d.get('after')}" for d in a.get("diff", [])],
        *[f"  why approval: {r}" for r in a.get("reasons", [])],
        f"  incident started by {a.get('started_by') or 'nobody known'}; expires {a['expires_at']}",
        f"  args_hash {a['args_hash']}",
    ]
    if a.get("decided_by"):
        lines.append(f"  decided by {a['decided_by']} at {a.get('decided_at')}")
    if a.get("message"):
        lines.append(f"  {a['message']}")
    return "\n".join(lines)


def run(args: argparse.Namespace, gw: Gateway, ask=input) -> int:
    if args.command == "list":
        status, data = gw.request("GET", "/approvals" if args.all else "/approvals?status=pending")
        if status != 200:
            return fail(status, data)
        items = data.get("approvals", [])
        print("\n\n".join(describe(a) for a in items) if items else "No pending approvals.")
        return 0
    if args.command == "decisions":
        path = "/decisions" + (f"?incident={args.incident}" if args.incident else "")
        status, data = gw.request("GET", path)
        if status != 200:
            return fail(status, data)
        for record in data.get("decisions", []):
            print(json.dumps(record, separators=(",", ":")))
        return 0
    if args.command == "separation-of-duties":
        if args.state:
            status, data = gw.request("POST", "/policy/settings", {"separation_of_duties": args.state == "on"})
        else:
            status, data = gw.request("GET", "/policy/settings")
        if status != 200:
            return fail(status, data)
        value = data.get("runtime", {}).get("separation_of_duties")
        print("separation of duties: " + {True: "on", False: "off (solo mode)", None: "on (policies/data.json default)"}[value])
        return 0
    if args.command == "kill-switch":
        status, data = gw.request("POST", "/kill-switch", {"mode": args.mode}) if args.mode else gw.request("GET", "/kill-switch")
        if status != 200:
            return fail(status, data)
        print(f"kill switch: {data.get('mode')}")
        return 0

    status, approval = gw.request("GET", f"/approvals/{args.id}")
    if status != 200:
        return fail(status, approval)
    print(describe(approval))
    if args.command == "show":
        return 0
    if approval["status"] != "pending":
        print(f"It is {approval['status']}; there is nothing to decide.", file=sys.stderr)
        return 1
    if args.command == "deny":
        status, data = gw.request("POST", f"/approvals/{args.id}/deny", {"reason": args.reason})
        if status != 200:
            return fail(status, data)
        print(data.get("message", "denied"))
        return 0
    if not args.yes:
        try:
            answer = ask(f"\nType 'approve' to let the gateway apply exactly this change as {gw.auth.human}: ")
        except EOFError:
            answer = ""
        if answer.strip().lower() != "approve":
            print("Not approved.")
            return 2
    status, data = gw.request("POST", f"/approvals/{args.id}/approve", {"args_hash": approval["args_hash"]})
    if status != 200:
        return fail(status, data)
    print(f"\n{data.get('message')}")
    for d in (data.get("result") or {}).get("diff", []):
        print(f"  {d.get('field')}: {d.get('before')} -> {d.get('after')}")
    return 0


def fail(status: int, data: dict[str, Any]) -> int:
    print(f"Refused ({status}): {data.get('error') or data.get('message') or data}", file=sys.stderr)
    return 1


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--gateway", default=GATEWAY_URL)
    sub = p.add_subparsers(dest="command", required=True)
    ls = sub.add_parser("list")
    ls.add_argument("--all", action="store_true", help="every status, not only pending")
    for name in ("show", "approve", "deny"):
        sp = sub.add_parser(name)
        sp.add_argument("id")
        if name == "approve":
            sp.add_argument("--yes", action="store_true", help="skip the typed confirmation")
        if name == "deny":
            sp.add_argument("--reason", default="denied by a human")
    dec = sub.add_parser("decisions")
    dec.add_argument("--incident")
    sod = sub.add_parser("separation-of-duties", help="on by default; off lets the incident's starter approve alone")
    sod.add_argument("state", nargs="?", choices=["on", "off"])
    ks = sub.add_parser("kill-switch")
    ks.add_argument("mode", nargs="?", choices=["off", "read-only", "stop"])
    args = p.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    try:
        auth = HumanAuth.from_keys()
    except CredentialError as e:
        print(f"{e}\nCreate your key with: python scripts/keys.py --dir .keys", file=sys.stderr)
        return 1
    try:
        return run(args, Gateway(auth, args.gateway))
    except httpx.HTTPError as e:
        print(f"The gateway at {args.gateway} is not reachable ({type(e).__name__}).", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
