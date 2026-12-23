"""Pinned MCP tool definitions: rug-pull protection.

gateway/pins.json records, per MCP route, a SHA-256 of every tool's definition (name, title,
description, input and output schema, annotations) and of the whole list. It is generated from
the code by scripts/repin_tools.py and reviewed like code. The gateway compares every tools/list
it relays with the pin. If a server's definitions change without an approved re-pin, the route is
blocked (no listing, no calls) and an alert is logged, until a human re-pins it.

The pin file also says which tools exist: a tool that is not pinned is unknown, and unknown is denied.
Runtime re-pins (POST /pins/<route>, scripts/repin_tools.py --gateway) are kept in
<data dir>/pins-approved.json and dropped once the committed pin file catches up.
"""

from __future__ import annotations

import hashlib
import inspect
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PIN_FILE_VERSION = 1
PINNED_FIELDS = ("name", "title", "description", "inputSchema", "outputSchema", "annotations")


def _digest(value: Any) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "sha256:" + hashlib.sha256(canonical.encode()).hexdigest()


def _normalized(value: Any, key: str | None = None) -> Any:
    """Descriptions are compared without their indentation. Python 3.13 strips docstring indents at
    compile time and 3.12 does not, so the same server code lists different whitespace on each
    (found live: pins made on 3.13 blocked every server running 3.12). Words still count."""
    if key == "description" and isinstance(value, str):
        return inspect.cleandoc(value)
    if isinstance(value, dict):
        return {k: _normalized(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalized(v) for v in value]
    return value


def tool_hash(tool: dict[str, Any]) -> str:
    return _digest(_normalized({k: tool[k] for k in PINNED_FIELDS if k in tool}))


def pin_of(tools: list[dict[str, Any]]) -> dict[str, Any]:
    per_tool = {str(t.get("name")): tool_hash(t) for t in tools}
    if len(per_tool) != len(tools):
        per_tool["<duplicate tool names>"] = _digest(sorted(str(t.get("name")) for t in tools))
    return {"hash": _digest(sorted(per_tool.items())), "tools": dict(sorted(per_tool.items()))}


def diff(pinned: dict[str, Any], live: dict[str, Any]) -> dict[str, list[str]]:
    old, new = pinned.get("tools", {}), live.get("tools", {})
    return {"added": sorted(set(new) - set(old)), "removed": sorted(set(old) - set(new)),
            "changed": sorted(n for n in set(old) & set(new) if old[n] != new[n])}


@dataclass
class PinStore:
    servers: dict[str, dict[str, Any]] = field(default_factory=dict)  # route -> {"hash", "tools": {name: hash}}
    approved_file: Path | None = None
    blocked: dict[str, dict[str, Any]] = field(default_factory=dict)  # route -> what changed

    @classmethod
    def load(cls, pins_file: Path, data_dir: Path | None = None) -> PinStore:
        data = json.loads(pins_file.read_text(encoding="utf-8")) if pins_file.exists() else {}
        store = cls(dict(data.get("servers", {})), data_dir / "pins-approved.json" if data_dir else None)
        if store.approved_file and store.approved_file.exists():
            overlay = json.loads(store.approved_file.read_text(encoding="utf-8"))
            for route, entry in overlay.items():
                # Only while the committed pin is still the one this re-pin replaced.
                if store.servers.get(route, {}).get("hash") == entry.get("replaces"):
                    store.servers[route] = entry["pin"]
        return store

    def route_tools(self) -> dict[str, set[str]]:
        return {route: set(pin.get("tools", {})) for route, pin in self.servers.items()}

    def check(self, route: str, tools: list[dict[str, Any]]) -> dict[str, Any] | None:
        """None if the listing matches the pin; otherwise what changed (and the route is now blocked)."""
        live = pin_of(tools)
        pinned = self.servers.get(route)
        if pinned is not None and pinned.get("hash") == live["hash"]:
            return None
        change = {"pinned": pinned.get("hash") if pinned else None, "live": live["hash"],
                  **diff(pinned or {}, live)}
        self.blocked[route] = change
        return change

    def approve(self, route: str, tools: list[dict[str, Any]], expected_hash: str) -> dict[str, Any]:
        """Pin what the server lists now, if it is what the human reviewed (`expected_hash`)."""
        live = pin_of(tools)
        if live["hash"] != expected_hash:
            raise ValueError("the server's tools changed again since you reviewed them; review the new list")
        replaces = self.servers.get(route, {}).get("hash")
        self.servers[route] = live
        self.blocked.pop(route, None)
        if self.approved_file is not None:
            overlay = json.loads(self.approved_file.read_text(encoding="utf-8")) if self.approved_file.exists() else {}
            overlay[route] = {"pin": live, "replaces": overlay.get(route, {}).get("replaces", replaces)}
            self.approved_file.parent.mkdir(parents=True, exist_ok=True)
            with self.approved_file.open("w", encoding="utf-8", newline="\n") as f:
                json.dump(overlay, f, indent=2)
        return live

    def observe(self, record: dict[str, Any]) -> None:
        """Replay: a route blocked before a restart stays blocked after it."""
        if record.get("event") != "pin":
            return
        route = str(record.get("route", "")).removeprefix("/mcp/")
        if record.get("pin_status") == "blocked":
            change = record.get("pin_change") or {}
            if change.get("live") != self.servers.get(route, {}).get("hash"):  # not since pinned
                self.blocked[route] = change
        elif record.get("pin_status") == "repinned" and record.get("pin_hash") == self.servers.get(route, {}).get("hash"):
            self.blocked.pop(route, None)

    def to_file(self) -> dict[str, Any]:
        return {"version": PIN_FILE_VERSION, "servers": dict(sorted(self.servers.items()))}
