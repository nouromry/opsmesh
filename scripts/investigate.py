"""Ask the incident-commander to investigate, and print its Markdown report.

    python scripts/investigate.py
    python scripts/investigate.py "HighErrorRate is firing on frontend" --window 5
    python scripts/investigate.py --json > report.json
    python scripts/investigate.py --apply      # Kubernetes: review the proposed change and apply it

Exit codes: 0 report printed, 1 investigation failed, 2 LLM rate limit reached.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))  # runs without `pip install -e .`

from agents.common.a2a import AgentReply, call_agent, discover  # noqa: E402
from agents.common.errors import RATE_LIMITED, AgentError  # noqa: E402
from agents.common.schema import ActionPlan, ApplyResult  # noqa: E402

COMMANDER_URL = "http://localhost:8201"
DEFAULT_ALERT = "Users report problems with the shop. Find the root cause."


async def investigate(
    alert: str = DEFAULT_ALERT, window_minutes: int = 10, url: str = COMMANDER_URL, timeout_s: float = 900
) -> AgentReply:
    async with httpx.AsyncClient() as http:
        card = await discover(http, url)
        return await call_agent(http, card, {"alert": alert, "window_minutes": window_minutes}, timeout_s)


async def apply(plan: ActionPlan, url: str = COMMANDER_URL, timeout_s: float = 120) -> ApplyResult:
    async with httpx.AsyncClient() as http:
        card = await discover(http, url)
        reply = await call_agent(http, card, {"apply": plan.model_dump(mode="json")}, timeout_s)
    return ApplyResult.model_validate(reply.data)


def review_and_apply(data: dict, url: str) -> int:
    """TEMPORARY (Phase 3): a y/N prompt in this terminal is the only approval. Phase 4 replaces it
    with the governance gateway (policy check, named approver, audit record)."""
    raw = data.get("action_plan")
    plan = ActionPlan.model_validate(raw) if raw else None
    if plan is None or plan.status != "proposed":
        print(f"\nNothing to apply. {plan.reason if plan else 'No change was proposed.'}")
        return 0
    print("\n" + "=" * 60)
    print(f"Proposed change: {plan.action} on {plan.namespace}/{plan.target}  (risk: {plan.risk})")
    print(f"Tool: {plan.tool} {plan.args or ''}")
    for d in plan.diff:
        print(f"  {d.get('field')}: {d.get('before')} -> {d.get('after')}")
    print(f"To undo: {plan.rollback_plan}")
    print(f"This dry-run expires at {plan.expires_at}.")
    print("=" * 60)
    try:
        answer = input("Apply? [y/N] ")
    except EOFError:
        answer = ""
    if answer.strip().lower() != "y":
        print("Not applied.")
        return 0
    try:
        result = asyncio.run(apply(plan, url))
    except AgentError as e:
        print(f"Not applied ({e.code}): {e.message}", file=sys.stderr)
        return 1
    print(result.to_markdown())
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Investigate an incident with the OpsMesh agents.")
    p.add_argument("alert", nargs="?", default=DEFAULT_ALERT, help="alert text or question")
    p.add_argument("--window", type=int, default=10, metavar="MIN", help="how many minutes to look back (1-60)")
    p.add_argument("--url", default=COMMANDER_URL)
    p.add_argument("--timeout", type=float, default=900, metavar="S")
    p.add_argument("--json", action="store_true", help="print the JSON report instead of Markdown")
    p.add_argument("--apply", action="store_true",
                   help="after the report, show the proposed change and ask whether to apply it (TEMPORARY until Phase 4)")
    args = p.parse_args()
    if args.json and args.apply:
        p.error("--apply asks a question in the terminal; it cannot be combined with --json")

    sys.stdout.reconfigure(encoding="utf-8")  # Windows consoles default to a legacy code page
    print(f"Investigating via {args.url} ...", file=sys.stderr)
    try:
        reply = asyncio.run(investigate(args.alert, args.window, args.url, args.timeout))
    except AgentError as e:
        print(f"Investigation failed ({e.code}): {e.message}\nLLM calls used: {e.llm_calls}", file=sys.stderr)
        return 2 if e.code == RATE_LIMITED else 1
    print(json.dumps(reply.data, indent=2, ensure_ascii=False) if args.json else reply.markdown)
    return review_and_apply(reply.data, args.url) if args.apply else 0


if __name__ == "__main__":
    sys.exit(main())
