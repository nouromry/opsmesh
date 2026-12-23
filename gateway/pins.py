"""Pinned MCP tool definitions (gateway/pins.json).

The pin file records, for each MCP route, a hash of every tool's definition. It also tells the
gateway which tools exist on each route: a tool that is not pinned is unknown, and unknown is denied.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PIN_FILE_VERSION = 1


@dataclass
class PinStore:
    servers: dict[str, dict[str, Any]] = field(default_factory=dict)  # route -> {"hash", "tools": {name: hash}}

    @classmethod
    def load(cls, pins_file: Path, data_dir: Path | None = None) -> PinStore:
        data = json.loads(pins_file.read_text(encoding="utf-8")) if pins_file.exists() else {}
        return cls(dict(data.get("servers", {})))

    def route_tools(self) -> dict[str, set[str]]:
        return {route: set(pin.get("tools", {})) for route, pin in self.servers.items()}
