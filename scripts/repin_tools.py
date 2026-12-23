"""Review and approve changes to MCP tool definitions (the gateway blocks unpinned changes).

From the code (no cluster needed). Run this after changing a tool; commit the new gateway/pins.json:
    python scripts/repin_tools.py            # show what differs from gateway/pins.json (exit 1 if anything)
    python scripts/repin_tools.py --write    # update gateway/pins.json

On a running gateway, when it has blocked a route (needs your human key, .keys/humans/<you>.pem):
    python scripts/repin_tools.py --gateway http://localhost:8300                 # status of every route
    python scripts/repin_tools.py --gateway http://localhost:8300 --approve k8s   # review, then re-pin
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))  # runs without `pip install -e .`

from agents.common.auth import human_token  # noqa: E402
from gateway.pins import PinStore, diff, pin_of  # noqa: E402

PINS = ROOT / "gateway" / "pins.json"
KEYS = Path(os.getenv("OPSMESH_KEYS", ROOT / ".keys"))


def servers() -> dict:
    """Every MCP route, built from the code exactly as it is deployed (no backend is contacted)."""
    from mcp_servers.k8s.confirm import ConfirmSigner
    from mcp_servers.k8s.server import build_server as k8s
    from mcp_servers.logs.server import build_server as logs
    from mcp_servers.metrics.server import build_server as metrics

    signer = ConfirmSigner(b"0" * 32)
    return {"metrics": metrics(), "logs": logs(), "k8s-read": k8s(None, None, read_only=True), "k8s": k8s(None, signer)}


async def tools_from_code() -> dict[str, list[dict]]:
    """The tools/list JSON each server sends on the wire: the same bytes the gateway hashes."""
    from gateway.app import MCP_PROTOCOL_VERSION, PROTOCOL_VERSION_META

    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": {
        PROTOCOL_VERSION_META: MCP_PROTOCOL_VERSION, "io.modelcontextprotocol/clientCapabilities": {}}}}
    headers = {"accept": "application/json, text/event-stream", "mcp-protocol-version": MCP_PROTOCOL_VERSION,
               "mcp-method": "tools/list"}
    out = {}
    for route, server in servers().items():
        app = server.streamable_http_app(stateless_http=True, json_response=True, host="0.0.0.0")
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://mcp") as http:
                r = await http.post("/mcp", json=body, headers=headers)
                r.raise_for_status()
                out[route] = r.json()["result"]["tools"]
    return out


def pins_from_code() -> PinStore:
    return PinStore({route: pin_of(tools) for route, tools in asyncio.run(tools_from_code()).items()})


def show(route: str, change: dict) -> None:
    parts = [f"{k}: {', '.join(v)}" for k in ("added", "removed", "changed") if (v := change.get(k))]
    if parts:
        print(f"  {route}: {'; '.join(parts)}")
    elif change.get("pinned") and change.get("pinned") == change.get("live"):
        print(f"  {route}: matches the pin; re-pinning only lifts the block (e.g. one replayed from the log)")
    else:
        print(f"  {route}: same tools, other list hash")


def from_code(write: bool) -> int:
    current = PinStore.load(PINS)
    fresh = pins_from_code()
    changed = {r: diff(current.servers.get(r, {}), p) for r, p in fresh.servers.items()
               if current.servers.get(r, {}).get("hash") != p["hash"]}
    changed |= {r: {"removed": ["(whole route)"]} for r in current.servers if r not in fresh.servers}
    if not changed:
        print(f"{PINS.relative_to(ROOT).as_posix()} matches the code.")
        return 0
    print("Tool definitions differ from the pins:")
    for route, change in changed.items():
        show(route, change)
    if not write:
        print("Review the changes, then run with --write and commit gateway/pins.json.")
        return 1
    with PINS.open("w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(fresh.to_file(), indent=2) + "\n")
    print(f"Wrote {PINS.relative_to(ROOT).as_posix()}.")
    return 0


def on_gateway(url: str, approve: str | None, human: str, yes: bool) -> int:
    key = (KEYS / "humans" / f"{human}.pem").read_bytes()
    headers = {"authorization": f"Bearer {human_token(human, key)}"}
    with httpx.Client(base_url=url, timeout=30) as http:
        r = http.get("/pins", headers=headers)
        if r.status_code != 200:
            print(f"The gateway refused: {r.status_code} {r.text[:300]}")
            return 1
        routes = r.json()["routes"]
        if approve is None:
            for route, e in routes.items():
                state = "BLOCKED" if e["blocked"] else ("ok" if e.get("live") == e["pinned"] else "differs")
                print(f"{route:9} {state:8} pinned {e['pinned']}  live {e.get('live', e.get('error'))}")
            return 0
        entry = routes.get(approve)
        if entry is None or "live" not in entry:
            print(f"No live tool list for {approve}: {entry and entry.get('error')}")
            return 1
        print(f"Route /mcp/{approve}: pinned {entry['pinned']}, live {entry['live']}")
        show(approve, entry)
        for name in entry.get("added", []) + entry.get("changed", []):
            print(f"\n--- {name} ---\n{json.dumps(entry['definitions'][name], indent=2)}")
        if not yes and input("\nPin the live definitions? [y/N] ").strip().lower() != "y":
            print("Not re-pinned.")
            return 0
        r = http.post(f"/pins/{approve}", json={"hash": entry["live"]}, headers=headers)
        print(r.json())
        return 0 if r.status_code == 200 else 1


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--write", action="store_true", help="update gateway/pins.json from the code")
    p.add_argument("--gateway", metavar="URL", help="work on a running gateway instead of the code")
    p.add_argument("--approve", metavar="ROUTE", help="with --gateway: re-pin this route after review")
    p.add_argument("--human", default=os.getenv("OPSMESH_HUMAN", "operator"))
    p.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    args = p.parse_args()
    if args.gateway:
        return on_gateway(args.gateway.rstrip("/"), args.approve, args.human, args.yes)
    return from_code(args.write)


if __name__ == "__main__":
    sys.exit(main())
