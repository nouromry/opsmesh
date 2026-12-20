"""Logic shared by the specialist agents: one MCP server, one question, structured findings."""

from __future__ import annotations

import json
import re
import time
from typing import Any

from mcp import Client
from pydantic import ValidationError

from agents.common.a2a import AgentOutput
from agents.common.errors import TOOLS_UNAVAILABLE, AgentError
from agents.common.llm import LLM, MeteredLLM, ask_json, parse_json, schema_prompt
from agents.common.loop import Budget, LoopResult, run_tool_loop
from agents.common.schema import AgentStats, Finding, FindingsDraft, SpecialistReport, SpecialistRequest
from agents.common.security import UNTRUSTED_RULES
from agents.common.trace import Trace

_UNIT_S = {"s": 1, "m": 60, "h": 3600}


def limit_to_window(window_minutes: int):
    """Stop tools from looking back past the investigation window, whatever the model asks for."""

    def policy(schema: dict[str, Any], args: dict[str, Any]) -> dict[str, Any]:
        props = schema.get("properties", {})
        args = dict(args)
        if "minutes" in props:
            asked = args.get("minutes", props["minutes"].get("default", window_minutes))
            if not isinstance(asked, (int, float)) or asked > window_minutes:
                asked = window_minutes
            args["minutes"] = asked
        if "window" in props:
            asked = args.get("window", props["window"].get("default", ""))
            m = re.fullmatch(r"(\d+)([smh])", str(asked))
            if m and int(m[1]) * _UNIT_S[m[2]] > window_minutes * 60:
                asked = f"{window_minutes}m"
            if asked:
                args["window"] = asked
        return args

    return policy


def tool_name(text: str, known: set[str]) -> str | None:
    """Match "metrics-mcp.compare_services(...)" to the tool that was really called."""
    return next((t for t in sorted(known, key=len, reverse=True) if t in text), None)


class Specialist:
    def __init__(self, name: str, llm: LLM, mcp_target: Any, instructions: str, budget: Budget | None = None):
        self.name = name
        self.llm = llm
        self.mcp_target = mcp_target  # URL, or an MCPServer instance in tests
        self.instructions = instructions
        self.budget = budget or Budget.from_env()

    async def handle(self, payload: dict[str, Any], _text: str) -> AgentOutput:
        req = SpecialistRequest.model_validate(payload)
        report = await self.investigate(req)
        return AgentOutput(name="findings", data=report.model_dump(mode="json"))

    async def investigate(self, req: SpecialistRequest) -> SpecialistReport:
        start = time.monotonic()
        llm = MeteredLLM(self.llm)
        trace = Trace(req.incident_id, self.name)
        system = (
            f"{self.instructions}\n\n{UNTRUSTED_RULES}\n\n"
            f"You may make at most {self.budget.max_tool_calls} tool calls. Ask for several in one turn when you can. "
            "Every finding must come from a tool result and name that tool. "
            f"When you know enough, stop calling tools. {schema_prompt(FindingsDraft)}"
        )
        user = f"Question: {req.question}\nOnly look at the last {req.window_minutes} minutes."
        try:
            loop = await self._gather(llm, system, user, trace, req.window_minutes)
            draft = await self._conclude(llm, loop, req)
        except AgentError as e:
            e.llm_calls = llm.calls
            raise

        succeeded = {r.name for r in trace.records if r.ok}
        findings = []
        for f in draft.findings:
            if tool := tool_name(f.tool, succeeded):  # drop findings that no tool call supports
                findings.append(Finding(tool=tool, service=f.service, finding=f.finding))
        return SpecialistReport(
            agent=self.name,
            summary=draft.summary,
            suspected_service=draft.suspected_service,
            findings=findings,
            open_questions=draft.open_questions,
            suspected_injections=loop.injections,
            trace=trace.records,
            stats=AgentStats(
                agent=self.name,
                model=llm.model,
                llm_calls=llm.calls,
                tool_calls=loop.tool_calls,
                tokens=llm.tokens,
                duration_s=round(time.monotonic() - start, 1),
                stopped_by=loop.stopped_by,
            ),
        )

    async def _gather(self, llm: LLM, system: str, user: str, trace: Trace, window: int) -> LoopResult:
        failure: AgentError | None = None
        try:
            async with Client(self.mcp_target) as mcp:
                try:
                    return await run_tool_loop(llm, mcp, system, user, trace, self.budget, limit_to_window(window))
                except AgentError as e:
                    failure = e  # re-raised below: leaving the client would wrap it in an ExceptionGroup
        except Exception as e:
            if failure is None:
                raise AgentError(TOOLS_UNAVAILABLE, f"{self.name} could not use its MCP server ({type(e).__name__}).") from e
        assert failure is not None
        raise failure

    async def _conclude(self, llm: LLM, loop: LoopResult, req: SpecialistRequest) -> FindingsDraft:
        """Use the loop's answer if it is valid; otherwise ask once more with just the evidence."""
        try:
            return parse_json(loop.answer, FindingsDraft)
        except (ValueError, ValidationError):
            pass
        evidence = json.dumps(loop.results)
        return await ask_json(
            llm,
            f"{self.instructions}\n\n{UNTRUSTED_RULES}\n\nNo more tool calls are possible. "
            "Write your findings from the tool results below.",
            f"Question: {req.question}\n\nTool results:\n{evidence}",
            FindingsDraft,
        )
