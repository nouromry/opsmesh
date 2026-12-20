"""Ask the incident-commander to investigate, and print its Markdown report.

    python scripts/investigate.py
    python scripts/investigate.py "HighErrorRate is firing on frontend" --window 5
    python scripts/investigate.py --json > report.json

Exit codes: 0 report printed, 1 investigation failed, 2 LLM rate limit reached.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

import httpx

from agents.common.a2a import AgentReply, call_agent, discover
from agents.common.errors import RATE_LIMITED, AgentError

COMMANDER_URL = "http://localhost:8201"
DEFAULT_ALERT = "Users report problems with the shop. Find the root cause."


async def investigate(
    alert: str = DEFAULT_ALERT, window_minutes: int = 10, url: str = COMMANDER_URL, timeout_s: float = 900
) -> AgentReply:
    async with httpx.AsyncClient() as http:
        card = await discover(http, url)
        return await call_agent(http, card, {"alert": alert, "window_minutes": window_minutes}, timeout_s)


def main() -> int:
    p = argparse.ArgumentParser(description="Investigate an incident with the OpsMesh agents.")
    p.add_argument("alert", nargs="?", default=DEFAULT_ALERT, help="alert text or question")
    p.add_argument("--window", type=int, default=10, metavar="MIN", help="how many minutes to look back (1-60)")
    p.add_argument("--url", default=COMMANDER_URL)
    p.add_argument("--timeout", type=float, default=900, metavar="S")
    p.add_argument("--json", action="store_true", help="print the JSON report instead of Markdown")
    args = p.parse_args()

    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to a legacy code page
    print(f"Investigating via {args.url} ...", file=sys.stderr)
    try:
        reply = asyncio.run(investigate(args.alert, args.window, args.url, args.timeout))
    except AgentError as e:
        print(f"Investigation failed ({e.code}): {e.message}\nLLM calls used: {e.llm_calls}", file=sys.stderr)
        return 2 if e.code == RATE_LIMITED else 1
    print(json.dumps(reply.data, indent=2, ensure_ascii=False) if args.json else reply.markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
