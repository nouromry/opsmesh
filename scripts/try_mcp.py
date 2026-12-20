"""Call the running MCP servers like an agent would. Run after `docker compose up`.

    python scripts/try_mcp.py
"""

import json

import anyio
from mcp import Client


async def show(client: Client, tool: str, args: dict | None = None) -> None:
    res = await client.call_tool(tool, args or {})
    print(f"\n=== {tool}({args or ''}) ===")
    print(json.dumps(res.structured_content, indent=2)[:2000] if not res.is_error else res.content)


async def main() -> None:
    async with Client("http://localhost:8101/mcp") as m:
        print("metrics-mcp protocol:", m.protocol_version)
        await show(m, "get_active_alerts")
        await show(m, "compare_services", {"window": "1m"})
    async with Client("http://localhost:8102/mcp") as lg:
        await show(lg, "errors_across_services", {"minutes": 5})
        await show(lg, "error_summary", {"service": "inventory", "minutes": 5})


anyio.run(main)
