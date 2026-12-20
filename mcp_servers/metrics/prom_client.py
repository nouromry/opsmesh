from __future__ import annotations

import os
from typing import Any, Protocol

import httpx


class PromAPI(Protocol):
    async def query(self, promql: str) -> list[dict[str, Any]]: ...
    async def alerts(self) -> list[dict[str, Any]]: ...


class PrometheusClient:
    def __init__(self, base_url: str | None = None, timeout: float = 5.0):
        self.base_url = (base_url or os.getenv("PROMETHEUS_URL", "http://localhost:9090")).rstrip("/")
        self.timeout = timeout

    async def _get(self, path: str, params: dict | None = None) -> Any:
        async with httpx.AsyncClient(timeout=self.timeout) as c:
            r = await c.get(f"{self.base_url}{path}", params=params)
            r.raise_for_status()
            body = r.json()
        if body.get("status") != "success":
            raise RuntimeError(f"prometheus error: {body.get('error', body)}")
        return body["data"]

    async def query(self, promql: str) -> list[dict[str, Any]]:
        data = await self._get("/api/v1/query", {"query": promql})
        return data.get("result", [])

    async def alerts(self) -> list[dict[str, Any]]:
        data = await self._get("/api/v1/alerts")
        return data.get("alerts", [])
