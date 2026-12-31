"""Everything that touches the A2A SDK (a2a-sdk 1.4, protocol 1.0): cards, server, client, auth hook."""

from __future__ import annotations

import logging
import os
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

import httpx
from a2a.client import A2ACardResolver, ClientCallContext, ClientConfig, ClientFactory
from a2a.helpers import get_data_parts, get_message_text, new_data_part, new_message, new_task_from_user_message, new_text_part
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes import create_agent_card_routes, create_jsonrpc_routes
from a2a.server.tasks import InMemoryTaskStore, TaskUpdater
from a2a.types import (
    AgentCapabilities,
    AgentCard,
    AgentInterface,
    AgentSkill,
    Role,
    SendMessageRequest,
    Task,
    TaskState,
)
from pydantic import ValidationError
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from agents.common import telemetry
from agents.common.auth import INCIDENT_META, AuthHook, CredentialError
from agents.common.errors import AGENT_UNAVAILABLE, BAD_REQUEST, INTERNAL, AgentError

log = logging.getLogger("opsmesh.a2a")


# ---------- auth hook (agents/common/auth.py) ----------

AUTH = AuthHook()  # no identity: unit tests and direct local runs


# ---------- server ----------

@dataclass
class AgentOutput:
    name: str
    data: dict[str, Any]
    markdown: str | None = None


Handler = Callable[[dict[str, Any], str], Awaitable[AgentOutput]]  # (JSON payload, plain text) -> output


def build_card(name: str, description: str, url: str, skills: list[AgentSkill]) -> AgentCard:
    return AgentCard(
        name=name,
        description=description,
        version="0.2.0",
        supported_interfaces=[
            AgentInterface(url=url.rstrip("/") + "/", protocol_binding="JSONRPC", protocol_version="1.0")
        ],
        capabilities=AgentCapabilities(streaming=False),  # the gateway relays plain JSON-RPC
        default_input_modes=["application/json", "text/plain"],
        default_output_modes=["application/json", "text/markdown"],
        skills=skills,
    )


class HandlerExecutor(AgentExecutor):
    """Runs a plain async function as an A2A task and publishes its output as an artifact.
    The task is one span, a child of the caller's (the traceparent in the message metadata)."""

    def __init__(self, handler: Handler, agent: str = "agent"):
        self.handler = handler
        self.agent = agent

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        metadata = dict(context.message.metadata) if context.message and context.message.metadata else {}
        incident = metadata.get(INCIDENT_META) if isinstance(metadata.get(INCIDENT_META), str) else None
        with telemetry.span(f"agent {self.agent}", kind=telemetry.SpanKind.SERVER,
                            parent=telemetry.extract_from(metadata), incident_id=incident, agent=self.agent) as s:
            outcome = await self._execute(context, event_queue)
            if outcome:
                telemetry.fail(s, outcome)

    async def _execute(self, context: RequestContext, event_queue: EventQueue) -> str | None:
        task = context.current_task
        if task is None:
            task = new_task_from_user_message(context.message)
            await event_queue.enqueue_event(task)
        updater = TaskUpdater(event_queue, task.id, task.context_id)
        await updater.start_work()
        try:
            payloads = [p for p in get_data_parts(context.message.parts) if isinstance(p, dict)]
            out = await self.handler(payloads[0] if payloads else {}, get_message_text(context.message))
        except ValidationError as e:
            fields = ", ".join(".".join(map(str, err["loc"])) or "request" for err in e.errors())
            error = AgentError(BAD_REQUEST, f"Invalid request: {fields}")
        except AgentError as e:
            error = e
        except Exception:
            # The SDK would send the raw exception text to the caller.
            log.exception("agent failed")
            error = AgentError(INTERNAL, "The agent failed unexpectedly. See its logs.")
        else:
            parts = [new_data_part(out.data, "application/json")]
            if out.markdown:
                parts.append(new_text_part(out.markdown, "text/markdown"))
            await updater.add_artifact(parts, name=out.name)
            await updater.complete()
            return None
        detail = {"error": error.code, "llm_calls": error.llm_calls}
        await updater.failed(updater.new_agent_message([new_text_part(error.message), new_data_part(detail)]))
        return error.code

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        await TaskUpdater(event_queue, context.task_id, context.context_id).cancel()


def build_app(card: AgentCard, handler: Handler, auth: AuthHook | None = None) -> Starlette:
    async def health(_request: Any) -> JSONResponse:
        return JSONResponse({"status": "ok", "agent": card.name})

    auth = auth or AUTH
    card = auth.sign_card(card)
    request_handler = DefaultRequestHandler(HandlerExecutor(handler, card.name), InMemoryTaskStore(), card)
    return Starlette(
        routes=[
            Route("/health", health),
            *create_agent_card_routes(card),
            *create_jsonrpc_routes(request_handler, "/", context_builder=auth.incoming()),
        ]
    )


# ---------- client ----------

@dataclass
class AgentReply:
    data: dict[str, Any]
    markdown: str


async def _headers(auth: AuthHook | None, incident_id: str | None) -> dict[str, str]:
    try:
        return await (auth or AUTH).headers(incident_id)
    except CredentialError as e:
        raise AgentError(AGENT_UNAVAILABLE, f"No credential for the gateway: {e}") from e


def _origin(url: str) -> tuple[str, str]:
    parts = urlsplit(url)
    return parts.scheme, parts.netloc


async def _gateway_refusal(http: httpx.AsyncClient, base_url: str, headers: dict[str, str]) -> str | None:
    """The SDK hides why a card fetch failed; the gateway says why (kill switch, scopes) in its error."""
    try:
        r = await http.get(f"{base_url.rstrip('/')}/.well-known/agent-card.json", headers=headers, timeout=10)
        message = r.json().get("error", {}).get("message", "")
    except Exception:
        return None
    return message if isinstance(message, str) and message.startswith("Denied by the OpsMesh gateway") else None


async def discover(http: httpx.AsyncClient, base_url: str, auth: AuthHook | None = None,
                   incident_id: str | None = None) -> AgentCard:
    """Fetch an Agent Card. It may only point back at the host it came from."""
    headers = telemetry.inject_into(dict(await _headers(auth, incident_id)))
    try:
        card = await A2ACardResolver(http, base_url).get_agent_card(http_kwargs={"headers": headers})
    except Exception as e:
        reason = await _gateway_refusal(http, base_url, headers)
        raise AgentError(AGENT_UNAVAILABLE, reason or f"No Agent Card at {base_url} ({type(e).__name__}).") from e
    if any(_origin(i.url) != _origin(base_url) for i in card.supported_interfaces):
        raise AgentError(AGENT_UNAVAILABLE, f"The Agent Card at {base_url} points to a different host.")
    return card


async def call_agent(
    http: httpx.AsyncClient, card: AgentCard, payload: dict[str, Any], timeout_s: float, auth: AuthHook | None = None,
    incident_id: str | None = None,
) -> AgentReply:
    """Send one JSON payload, wait for the task to finish and return its artifact.

    The incident id travels as a header and in the message metadata, so the gateway can tie the
    call to an incident and check that both say the same."""
    auth = auth or AUTH
    factory = ClientFactory(ClientConfig(httpx_client=http, streaming=False))
    client = factory.create(card, interceptors=auth.outgoing())
    message = new_message([new_data_part(payload, "application/json")], role=Role.ROLE_USER)
    if incident_id:
        message.metadata.update({INCIDENT_META: incident_id})
    carrier = telemetry.inject_into({})  # W3C trace context, in the message metadata (not a header)
    if carrier:
        message.metadata.update(carrier)
    request = SendMessageRequest(message=message)
    task: Task | None = None
    context = ClientCallContext(timeout=timeout_s, service_parameters=await _headers(auth, incident_id))
    try:
        async for event in client.send_message(request, context=context):
            if event.HasField("task"):
                task = event.task
    except Exception as e:
        raise AgentError(AGENT_UNAVAILABLE, f"{card.name} could not be reached ({type(e).__name__}).") from e
    if task is None:
        raise AgentError(AGENT_UNAVAILABLE, f"{card.name} did not return a task.")

    if task.status.state != TaskState.TASK_STATE_COMPLETED:
        message = task.status.message
        details = [p for p in get_data_parts(message.parts) if isinstance(p, dict)]
        detail = details[0] if details else {}
        raise AgentError(
            str(detail.get("error", INTERNAL)),
            get_message_text(message) or f"{card.name} did not complete the task.",
            llm_calls=int(detail.get("llm_calls", 0)),
        )

    parts = [p for a in task.artifacts for p in a.parts]
    data = [p for p in get_data_parts(parts) if isinstance(p, dict)]
    if not data:
        raise AgentError(INTERNAL, f"{card.name} returned no data.")
    return AgentReply(data=data[0], markdown="\n".join(p.text for p in parts if p.HasField("text")))


def serve(app: Starlette, default_port: int) -> None:
    import uvicorn

    uvicorn.run(app, host=os.getenv("HOST", "0.0.0.0"), port=int(os.getenv("PORT", str(default_port))), log_level="warning")
