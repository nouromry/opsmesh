"""Opens every MCP endpoint an agent may use and exposes one merged, filtered tool list."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from typing import Any, TypeVar

from mcp import Client

from agents.common import telemetry
from agents.common.auth import INCIDENT_META, AuthHook
from agents.common.errors import TOOLS_UNAVAILABLE, AgentError
from agents.common.identity import McpAccess

T = TypeVar("T")


@dataclass
class ToolBox:
    tools: dict[str, Any] = field(default_factory=dict)  # name -> MCP Tool, offered to the LLM
    _clients: dict[str, Client] = field(default_factory=dict)  # every allowed tool (LLM and code)
    code_only: set[str] = field(default_factory=set)
    unavailable: list[str] = field(default_factory=list)  # endpoints that could not be opened
    incident_id: str | None = None
    agent: str | None = None

    async def call(self, name: str, args: dict[str, Any]) -> Any:
        if name not in self._clients:
            raise KeyError(name)
        meta = {INCIDENT_META: self.incident_id} if self.incident_id else None  # the gateway ties the call to it
        # The MCP SDK puts this span's traceparent in _meta; arguments and results stay out of the trace.
        with telemetry.span(f"tool {name}", kind=telemetry.SpanKind.CLIENT, incident_id=self.incident_id,
                            agent=self.agent, tool=name) as s:
            result = await self._clients[name].call_tool(name, args, meta=meta)
            if getattr(result, "is_error", False):
                telemetry.fail(s, "tool_error")
            else:
                held = (getattr(result, "structured_content", None) or {}).get("opsmesh_gateway") \
                    if isinstance(getattr(result, "structured_content", None), dict) else None
                if isinstance(held, dict) and held.get("decision"):
                    s.set_attributes(telemetry.attrs(decision=held["decision"], approval_id=held.get("approval_id"),
                                                     risk=held.get("risk")))
            return result


async def with_tools(endpoints: list[tuple[McpAccess, Any]], agent: str, fn: Callable[[ToolBox], Awaitable[T]],
                     auth: AuthHook | None = None, incident_id: str | None = None) -> T:
    """Run `fn` with every reachable endpoint open. `endpoints` pairs an access rule with a URL or an
    in-process server. An endpoint that is down is skipped and reported in `unavailable`. URLs are
    called with the agent's credential (`auth`) and the incident id."""
    failure: AgentError | None = None
    result: Any = None
    try:
        async with AsyncExitStack() as stack:
            box = ToolBox(incident_id=incident_id, agent=agent)
            for access, target in endpoints:
                try:
                    http_auth = auth.mcp_auth(incident_id) if auth is not None and isinstance(target, str) else None
                    client = await stack.enter_async_context(Client(target, auth=http_auth) if http_auth else Client(target))
                    listed = (await client.list_tools()).tools
                except Exception:
                    box.unavailable.append(access.server)
                    continue
                for tool in listed:
                    if tool.name in box._clients:
                        raise RuntimeError(f"tool {tool.name} is offered by two MCP servers")
                    if access.tools is None or tool.name in access.tools:
                        box.tools[tool.name] = tool
                        box._clients[tool.name] = client
                    elif tool.name in access.code_tools:
                        box.code_only.add(tool.name)
                        box._clients[tool.name] = client
            if not box._clients:
                failure = AgentError(TOOLS_UNAVAILABLE, f"{agent} could not reach any of its MCP servers.")
            else:
                try:
                    result = await fn(box)
                except AgentError as e:
                    failure = e  # raised below: leaving the clients would wrap it in an ExceptionGroup
    except Exception as e:
        if failure is None:
            raise AgentError(TOOLS_UNAVAILABLE, f"{agent} lost its MCP connection ({type(e).__name__}).") from e
    if failure is not None:
        raise failure
    return result
