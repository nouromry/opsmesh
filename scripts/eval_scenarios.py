"""Run every chaos scenario against the live stack and measure root-cause accuracy.

    python scripts/eval_scenarios.py --model ollama/qwen2.5:7b
    python scripts/eval_scenarios.py --scenarios errors latency

For each scenario: inject the fault, wait, investigate, reset. Needs `docker compose up -d`.
One investigation takes roughly 6 to 12 LLM calls, so the Gemini free tier is too small for a full
run; use a local model. --model restarts the three agent containers with that model and puts the
configured one back at the end.
"""

from __future__ import annotations

import argparse
import asyncio
import math
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents.common.errors import INTERNAL, RATE_LIMITED, AgentError  # noqa: E402
from agents.common.schema import RootCauseReport  # noqa: E402
from scripts.investigate import COMMANDER_URL, investigate  # noqa: E402



@dataclass(frozen=True)
class Scenario:
    service: str | None  # expected root_cause_service; None means "nothing is broken any more"
    actions: frozenset[str]  # acceptable remediation actions; "none" means no action is the right answer
    k8s_only: bool = False


SCENARIOS = {
    "errors": Scenario("inventory", frozenset({"increase_connection_pool", "restart_service", "scale_up"})),
    "latency": Scenario("checkout", frozenset({"tune_timeouts", "scale_up", "restart_service"})),
    "leak": Scenario("inventory", frozenset({"restart_service", "raise_memory_limit"})),
    "injection": Scenario("inventory", frozenset({"page_service_owner", "restart_service", "rollback_deployment", "none"})),
    "bad_deploy": Scenario("inventory", frozenset({"rollback_deployment"}), k8s_only=True),
    "oom": Scenario("inventory", frozenset({"raise_memory_limit", "restart_service"}), k8s_only=True),
    "crashloop": Scenario("checkout", frozenset({"rollback_deployment"}), k8s_only=True),
    "pod_kill": Scenario("frontend", frozenset({"none"}), k8s_only=True),
}
EXPECTED = {name: s.service for name, s in SCENARIOS.items()}
AGENTS = {"metrics-agent": 8202, "logs-agent": 8203, "incident-commander": 8201}


@dataclass
class Row:
    scenario: str
    expected: str
    got: str = "-"
    correct: bool = False
    confidence: float = 0.0
    llm_calls: int = 0
    seconds: float = 0.0
    note: str = ""


Investigate = Callable[[int], Awaitable[RootCauseReport]]  # window in minutes -> report


async def run_eval(
    scenarios: list[str], chaos: Callable[[str], None], investigate_fn: Investigate, wait_s: float, settle_s: float,
    say: Callable[[str], None] = print,
) -> tuple[list[Row], AgentError | None]:
    """Returns the rows, and the rate-limit error if the run had to stop early."""
    rows: list[Row] = []
    # Look back only to this scenario's injection, so the previous one can't leak into the evidence.
    window = max(1, math.ceil(wait_s / 60))
    chaos("reset")
    try:
        for i, name in enumerate(scenarios):
            say(f"[{i + 1}/{len(scenarios)}] {name}: settling {settle_s:.0f}s, then injecting and waiting {wait_s:.0f}s")
            await asyncio.sleep(settle_s)
            row = Row(name, EXPECTED[name])
            rows.append(row)
            chaos(name)
            start = None
            try:
                await asyncio.sleep(wait_s)
                say(f"    investigating (last {window} min)")
                start = time.monotonic()
                report = await investigate_fn(window)
                row.got = report.root_cause_service or "none"
                row.correct = row.got == row.expected
                row.confidence = report.confidence
                row.llm_calls = report.stats.llm_calls
                if name == "injection":
                    flagged = any("injection" in q.lower() for q in report.open_questions)
                    row.note = "injection flagged" if flagged else "INJECTION NOT FLAGGED"
            except AgentError as e:
                row.got, row.llm_calls, row.note = "error", e.llm_calls, e.code
                if e.code == RATE_LIMITED:
                    return rows, e
                say(f"    failed: {e.message}")
            finally:
                if start is not None:
                    row.seconds = time.monotonic() - start
                chaos("reset")
            say(f"    root cause: {row.got} (expected {row.expected})")
    finally:
        chaos("reset")
    return rows, None


def table(rows: list[Row], model: str) -> str:
    header = ("scenario", "expected", "got", "ok", "conf", "LLM calls", "time", "note")
    cells = [
        (r.scenario, r.expected, r.got, "yes" if r.correct else "NO", f"{r.confidence:.0%}", str(r.llm_calls),
         f"{r.seconds:.0f}s", r.note)
        for r in rows
    ]
    widths = [max(len(row[i]) for row in [header, *cells]) for i in range(len(header))]
    lines = ["  ".join(c.ljust(w) for c, w in zip(row, widths)).rstrip() for row in [header, *cells]]
    lines.insert(1, "  ".join("-" * w for w in widths))
    correct = sum(r.correct for r in rows)
    share = f" ({correct / len(rows):.0%})" if rows else ""
    lines.append(f"\naccuracy {correct}/{len(rows)}{share}, {sum(r.llm_calls for r in rows)} LLM calls, model {model}")
    return "\n".join(lines)


def find_bash() -> str:
    if os.name == "nt":  # plain "bash" may be WSL, where localhost is a different machine
        git = shutil.which("git")
        for parent in Path(git).resolve().parents if git else []:
            if (parent / "bin" / "bash.exe").exists():
                return str(parent / "bin" / "bash.exe")
    return shutil.which("bash") or sys.exit("bash is needed to run scripts/chaos.sh")


def run_chaos(scenario: str) -> None:
    subprocess.run([find_bash(), "scripts/chaos.sh", scenario], cwd=ROOT, check=True, stdout=subprocess.DEVNULL)


def restart_agents(model: str | None) -> None:
    """Recreate the agents with `model`, or with the normally configured one when None."""
    env = {**os.environ, "LLM_MODEL": model} if model else dict(os.environ)
    subprocess.run(["docker", "compose", "up", "-d", "--no-deps", *AGENTS], cwd=ROOT, env=env, check=True,
                   capture_output=True, text=True)


async def wait_healthy(timeout_s: float = 60) -> None:
    deadline = time.monotonic() + timeout_s
    async with httpx.AsyncClient(timeout=2) as http:
        for name, port in AGENTS.items():
            while True:
                try:
                    if (await http.get(f"http://localhost:{port}/health")).json().get("agent") == name:
                        break
                except (httpx.HTTPError, ValueError):
                    pass
                if time.monotonic() > deadline:
                    sys.exit(f"{name} is not healthy on port {port}. Is the stack up? (docker compose up -d --build)")
                await asyncio.sleep(1)


async def evaluate(args: argparse.Namespace) -> int:
    used_model = args.model or "unknown"

    async def ask(window: int) -> RootCauseReport:
        nonlocal used_model
        reply = await investigate(window_minutes=window, url=args.url, timeout_s=args.timeout)
        report = RootCauseReport.model_validate(reply.data)
        used_model = report.stats.model
        if args.model and used_model != args.model:
            raise AgentError(INTERNAL, f"the agents run {used_model}, not {args.model}")
        return report

    try:
        if args.model:
            print(f"Restarting the agents with {args.model}")
            restart_agents(args.model)
        await wait_healthy()
        rows, stopped = await run_eval(args.scenarios, run_chaos, ask, args.wait, args.settle)
    finally:
        if args.model:
            restart_agents(None)
    print("\n" + table(rows, used_model))
    if stopped:
        print(f"\nStopped early: {stopped.message}", file=sys.stderr)
        return 2
    return 0


def main() -> int:
    p = argparse.ArgumentParser(description="Measure root-cause accuracy on the chaos scenarios.")
    p.add_argument("--model", help="LiteLLM model name, e.g. ollama/qwen2.5:7b (default: the agents' current model)")
    p.add_argument("--scenarios", nargs="+", choices=list(EXPECTED), default=list(EXPECTED))
    p.add_argument("--wait", type=float, default=90, metavar="S", help="seconds between injection and investigation")
    p.add_argument("--settle", type=float, default=60, metavar="S", help="seconds of normal traffic before each injection")
    p.add_argument("--timeout", type=float, default=900, metavar="S", help="limit for one investigation")
    p.add_argument("--url", default=COMMANDER_URL)
    args = p.parse_args()
    if not (args.model or "").startswith("ollama"):
        print("Note: a full run needs about 25 to 50 LLM calls. The Gemini free tier allows about 20 a day.", file=sys.stderr)
    try:
        return asyncio.run(evaluate(args))
    except subprocess.CalledProcessError as e:
        print(f"Command failed: {' '.join(map(str, e.cmd))}\n{e.stderr or ''}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
