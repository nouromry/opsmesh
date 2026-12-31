"""metrics-mcp: read-only Prometheus access for OpsMesh agents (MCP spec 2026-07-28, stateless)."""

from __future__ import annotations

import math
import os
import re

from mcp.server.mcpserver import MCPServer

from mcp_servers.common import KNOWN_SERVICES, READ_ONLY, ToolInputError, check_service, untrusted
from mcp_servers.metrics.prom_client import PrometheusClient, PromAPI

MAX_PROMQL_LEN = 500
# Range selectors longer than 1h make queries expensive; agents rarely need more during an incident.
_RANGE_RE = re.compile(r"\[(\d+)([smhdwy])\]")
_MAX_RANGE_S = 3600
_UNIT_S = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}


def _scalar(result: list[dict]) -> float | None:
    if not result:
        return None
    v = float(result[0]["value"][1])
    return None if math.isnan(v) or math.isinf(v) else round(v, 4)


def build_server(prom: PromAPI | None = None) -> MCPServer:
    prom = prom or PrometheusClient()
    mcp = MCPServer(
        name="opsmesh-metrics",
        version="0.1.0",
        instructions=(
            "Read-only access to Prometheus metrics for the ShopLite services "
            f"({', '.join(KNOWN_SERVICES)}). Start with get_active_alerts, then get_service_health."
        ),
    )

    @mcp.tool(annotations=READ_ONLY, structured_output=True)
    async def list_services() -> dict:
        """List the services this server can report on, with their current scrape status (up/down)."""
        res = await prom.query('up{job="shoplite"}')
        status: dict[str, bool] = {}
        for r in res:
            # Kubernetes gives each target a "service" label (instance is a pod IP there);
            # docker-compose instances are named after the service.
            name = r["metric"].get("service") or r["metric"].get("instance", "").split(":")[0]
            status[name] = status.get(name, False) or r["value"][1] == "1"
        return {"services": [{"name": s, "up": status.get(s)} for s in KNOWN_SERVICES]}

    @mcp.tool(annotations=READ_ONLY, structured_output=True)
    async def get_active_alerts() -> dict:
        """Return alerts that are currently pending or firing in Prometheus."""
        alerts = await prom.alerts()
        slim = [
            {
                "name": a["labels"].get("alertname"),
                "service": a["labels"].get("service") or a["labels"].get("instance"),
                "severity": a["labels"].get("severity"),
                "state": a.get("state"),
                "since": a.get("activeAt"),
                "summary": a.get("annotations", {}).get("summary"),
            }
            for a in alerts
        ]
        return {"count": len(slim), "alerts": untrusted(slim, "prometheus/alerts")}

    @mcp.tool(annotations=READ_ONLY, structured_output=True)
    async def get_service_health(service: str, window: str = "2m") -> dict:
        """Golden signals for one service: requests/sec, error rate, p50/p95 latency, leaked memory, version.

        Args:
            service: one of frontend, checkout, inventory
            window: rate window, e.g. 1m, 2m, 5m (max 1h)
        """
        s = check_service(service)
        _check_window(window)
        q = {
            "rps": f'sum(rate(http_requests_total{{service="{s}"}}[{window}]))',
            "error_rate": (
                f'sum(rate(http_requests_total{{service="{s}",status=~"5.."}}[{window}]))'
                f' / sum(rate(http_requests_total{{service="{s}"}}[{window}]))'
            ),
            "p50_latency_s": (
                f'histogram_quantile(0.5, sum by (le) (rate(http_request_duration_seconds_bucket{{service="{s}"}}[{window}])))'
            ),
            "p95_latency_s": (
                f'histogram_quantile(0.95, sum by (le) (rate(http_request_duration_seconds_bucket{{service="{s}"}}[{window}])))'
            ),
            "leaked_bytes": f'max(shop_leaked_bytes{{service="{s}"}})',
        }
        out: dict = {"service": s, "window": window}
        for key, promql in q.items():
            out[key] = _scalar(await prom.query(promql))
        ver = await prom.query(f'shop_build_info{{service="{s}"}}')
        out["version"] = ver[0]["metric"].get("version") if ver else None
        return out

    @mcp.tool(annotations=READ_ONLY, structured_output=True)
    async def compare_services(window: str = "2m") -> dict:
        """Golden signals for every service side by side, to spot which tier the problem starts in."""
        _check_window(window)
        return {"services": [await get_service_health(s, window) for s in KNOWN_SERVICES]}

    @mcp.tool(annotations=READ_ONLY, structured_output=True)
    async def query_promql(promql: str) -> dict:
        """Run an instant PromQL query (read-only). Max 500 chars and range selectors up to 1h.

        Prefer get_service_health; use this only for questions it can't answer.
        """
        _check_promql(promql)
        res = await prom.query(promql)
        return {
            "series": len(res),
            "result": [{"labels": r.get("metric", {}), "value": r.get("value", [None, None])[1]} for r in res[:50]],
            "truncated": len(res) > 50,
        }

    return mcp


def _check_window(window: str) -> None:
    m = _RANGE_RE.fullmatch(f"[{window}]")
    if not m or int(m.group(1)) * _UNIT_S[m.group(2)] > _MAX_RANGE_S:
        raise ToolInputError("window must look like 30s, 2m, 1h and be at most 1h")


def _check_promql(promql: str) -> None:
    if not promql.strip():
        raise ToolInputError("empty query")
    if len(promql) > MAX_PROMQL_LEN:
        raise ToolInputError(f"query longer than {MAX_PROMQL_LEN} chars")
    for num, unit in _RANGE_RE.findall(promql):
        if int(num) * _UNIT_S[unit] > _MAX_RANGE_S:
            raise ToolInputError("range selectors are limited to 1h")


def main() -> None:
    from mcp_servers.common.telemetry import setup

    setup("metrics-mcp")
    build_server().run(
        "streamable-http",
        host=os.getenv("HOST", "0.0.0.0"),
        port=int(os.getenv("PORT", "8101")),
        stateless_http=True,
        json_response=True,
    )


if __name__ == "__main__":
    main()
