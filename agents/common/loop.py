"""The tool-calling loop used by the specialist agents.

list MCP tools -> convert to LLM tool schemas -> let the model call tools until it answers
or a budget (tool calls, tokens, time) runs out.
"""

from __future__ import annotations

import asyncio
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from agents.common.llm import LLM
from agents.common.security import find_injections
from agents.common.toolbox import ToolBox
from agents.common.trace import Trace

MAX_RESULT_CHARS = 12_000  # one huge result must not flood the model's context

ArgPolicy = Callable[[dict[str, Any], dict[str, Any]], dict[str, Any]]  # (input_schema, args) -> args


@dataclass(frozen=True)
class Budget:
    max_tool_calls: int = 8
    max_tokens: int = 60_000
    max_seconds: float = 120.0

    @classmethod
    def from_env(cls) -> Budget:
        return cls(
            max_tool_calls=min(int(os.getenv("AGENT_MAX_TOOL_CALLS", "8")), 8),  # 8 is a hard ceiling
            max_tokens=int(os.getenv("AGENT_MAX_TOKENS", "60000")),
            max_seconds=float(os.getenv("AGENT_MAX_SECONDS", "120")),
        )


@dataclass
class LoopResult:
    answer: str  # final text, empty if a budget stopped the loop first
    stopped_by: str  # "answer" | "max_tool_calls" | "max_tokens" | "max_seconds"
    tool_calls: int = 0
    results: list[dict[str, Any]] = field(default_factory=list)  # everything the tools returned
    injections: list[str] = field(default_factory=list)
    unavailable: list[str] = field(default_factory=list)  # MCP endpoints that were down


def to_llm_tool(tool: Any) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": tool.name,
            "description": tool.description or "",
            "parameters": tool.input_schema or {"type": "object", "properties": {}},
        },
    }


def envelope(tool: str, args: dict[str, Any], ok: bool, result: Any) -> dict[str, Any]:
    """What the model sees. JSON-encoded, so text inside a log line can't close the envelope."""
    out = {"untrusted_content": True, "tool": tool, "args": args, "ok": ok, "result": result}
    text = json.dumps(result, default=str)
    if len(text) > MAX_RESULT_CHARS:
        out |= {"result": text[:MAX_RESULT_CHARS], "truncated": True}
    return out


async def run_tool_loop(
    llm: LLM, box: ToolBox, system: str, user: str, trace: Trace, budget: Budget, arg_policy: ArgPolicy | None = None
) -> LoopResult:
    tools = box.tools  # only what this agent's identity allows; code-only tools are never offered
    llm_tools = [to_llm_tool(t) for t in tools.values()]
    messages: list[dict[str, Any]] = [{"role": "system", "content": system}, {"role": "user", "content": user}]
    out = LoopResult(answer="", stopped_by="answer")
    tokens, deadline = 0, time.monotonic() + budget.max_seconds

    while True:
        try:
            async with asyncio.timeout(max(0.0, deadline - time.monotonic())):
                reply = await llm.complete(messages, tools=llm_tools)
        except TimeoutError:
            out.stopped_by = "max_seconds"
            return out
        tokens += reply.tokens
        if not reply.tool_calls:
            out.answer = reply.text
            return out

        messages.append(reply.message)
        for call in reply.tool_calls:
            if out.tool_calls >= budget.max_tool_calls:
                out.stopped_by = "max_tool_calls"
                return out
            if time.monotonic() >= deadline:
                out.stopped_by = "max_seconds"
                return out
            out.tool_calls += 1
            result = await _call(box, call.name, call.arguments, trace, deadline, arg_policy)
            out.results.append(result)
            for text in find_injections(result["result"]):
                if text not in out.injections:
                    out.injections.append(text)
            messages.append({"role": "tool", "tool_call_id": call.id, "content": json.dumps(result)})

        # Checked after running the tools, so results already paid for are never thrown away.
        if out.tool_calls >= budget.max_tool_calls:
            out.stopped_by = "max_tool_calls"
            return out
        if tokens >= budget.max_tokens:
            out.stopped_by = "max_tokens"
            return out


async def _call(
    box: ToolBox, name: str, raw_args: str, trace: Trace, deadline: float,
    arg_policy: ArgPolicy | None,
) -> dict[str, Any]:
    """Run one tool call. Failures are returned to the model, never raised, and always traced."""
    start = time.monotonic()
    args: dict[str, Any] = {}
    error: str | None = None
    result: Any = None
    try:
        parsed = json.loads(raw_args or "{}")
        if not isinstance(parsed, dict):
            raise ValueError("arguments must be a JSON object")
        args = parsed
        if name not in box.tools:
            error, result = "unknown_tool", f"no such tool; available: {', '.join(box.tools)}"
        else:
            if arg_policy:
                args = arg_policy(box.tools[name].input_schema or {}, args)
            async with asyncio.timeout(max(0.0, deadline - time.monotonic())):
                res = await box.call(name, args)
            if res.is_error:
                error = "tool_error"
                result = " ".join(getattr(c, "text", "") for c in res.content)
            else:
                result = res.structured_content
    except ValueError as e:  # includes JSONDecodeError
        error, result = "bad_arguments", str(e)
    except TimeoutError:
        error, result = "timeout", "the tool did not answer in time"
    except Exception as e:
        error, result = "tool_unavailable", type(e).__name__
    trace.add("mcp_tool", name, args, time.monotonic() - start, error)
    return envelope(name, args, error is None, result)
