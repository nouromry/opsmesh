from __future__ import annotations

import os
import time
from typing import Any, Protocol

import httpx


class LokiAPI(Protocol):
    async def query_range(self, logql: str, minutes: int, limit: int) -> list[dict[str, Any]]: ...
    async def count(self, logql: str, minutes: int) -> int: ...


class LokiClient:
    def __init__(self, base_url: str | None = None, timeout: float = 5.0):
        self.base_url = (base_url or os.getenv("LOKI_URL", "http://localhost:3100")).rstrip("/")
        self.timeout = timeout

    async def query_range(self, logql: str, minutes: int, limit: int) -> list[dict[str, Any]]:
        """Return log entries newest first: [{"ts": ns, "labels": {...}, "line": str}]."""
        end = time.time_ns()
        start = end - minutes * 60 * 1_000_000_000
        params = {"query": logql, "start": start, "end": end, "limit": limit, "direction": "backward"}
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.get(f"{self.base_url}/loki/api/v1/query_range", params=params)
            r.raise_for_status()
            body = r.json()
        entries = []
        for stream in body.get("data", {}).get("result", []):
            for ts, line in stream.get("values", []):
                entries.append({"ts": int(ts), "labels": stream.get("stream", {}), "line": line})
        entries.sort(key=lambda e: e["ts"], reverse=True)
        return entries[:limit]

    async def count(self, logql: str, minutes: int) -> int:
        """Exact number of matching lines in the window (LogQL metric query)."""
        q = f"sum(count_over_time({logql} [{minutes}m]))"
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.get(f"{self.base_url}/loki/api/v1/query", params={"query": q, "time": time.time_ns()})
            r.raise_for_status()
            result = r.json().get("data", {}).get("result", [])
        return int(float(result[0]["value"][1])) if result else 0
