"""OpenTelemetry tracing for OpsMesh: one trace per incident, from investigate.py to the executed change.

Off unless OTEL_EXPORTER_OTLP_ENDPOINT is set: without it the OpenTelemetry API is a no-op and nothing
leaves the process. Spans carry ids and decisions (incident_id, agent, tool, decision, risk), never
arguments, tool results, log lines, tokens or keys. LLM spans record the model, token counts and
latency; prompts and answers only with OTEL_CAPTURE_PROMPTS=1, for local debugging.

The W3C trace context travels in A2A message metadata and in MCP `_meta` (the MCP SDK injects and
extracts it there itself), under the key "traceparent".
"""

from __future__ import annotations

import json
import logging
import os
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from typing import Any

from opentelemetry import trace
from opentelemetry.context import Context
from opentelemetry.propagate import extract, inject
from opentelemetry.trace import Span, SpanKind, Status, StatusCode

__all__ = ["SpanKind", "span", "setup", "inject_into", "extract_from", "trace_id", "traceparent"]

log = logging.getLogger("opsmesh.telemetry")

TRACEPARENT = "traceparent"
TRACESTATE = "tracestate"
PROMPT_LIMIT = 8_000  # characters of prompt or answer kept when capture is on
_configured: str | None = None

tracer = trace.get_tracer("opsmesh")


def enabled() -> bool:
    return bool(os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")) \
        and os.getenv("OTEL_SDK_DISABLED", "").lower() != "true"


def setup(service: str) -> bool:
    """Install the exporter once per process. OTEL_SERVICE_NAME overrides `service`."""
    global _configured
    if _configured is not None or not enabled():
        return _configured is not None
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    name = os.getenv("OTEL_SERVICE_NAME") or service
    provider = TracerProvider(resource=Resource.create({"service.name": name, "service.namespace": "opsmesh"}))
    # Small queue: a trace backend that is down must cost little memory, and losing spans is fine.
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(timeout=5), max_queue_size=512,
                                                   schedule_delay_millis=1000, export_timeout_millis=5000))
    trace.set_tracer_provider(provider)
    _configured = name
    log.info("tracing on: service %s, OTLP endpoint from the environment", name)
    return True


def flush(timeout_s: float = 5) -> None:
    provider = trace.get_tracer_provider()
    if hasattr(provider, "force_flush"):
        provider.force_flush(int(timeout_s * 1000))


def capture_prompts() -> bool:
    return os.getenv("OTEL_CAPTURE_PROMPTS", "").lower() in ("1", "true", "yes")


def attrs(**values: Any) -> dict[str, Any]:
    """OpsMesh span attributes, under the opsmesh.* prefix; None values are left out."""
    return {f"opsmesh.{k}": v for k, v in values.items() if v is not None}


# ----- context propagation -----

def inject_into(carrier: dict[str, Any], span: Span | None = None) -> dict[str, Any]:
    """Write traceparent (and tracestate) for `span`, or the current span, into a metadata dict.
    Values from the caller's carrier are replaced, never merged."""
    carrier.pop(TRACEPARENT, None)
    carrier.pop(TRACESTATE, None)
    inject(carrier, trace.set_span_in_context(span) if span is not None else None)
    return carrier


def extract_from(*carriers: Mapping[str, Any] | None) -> Context | None:
    """The first carrier with a valid traceparent wins. None when there is none (a new trace starts)."""
    for carrier in carriers:
        if not carrier or not isinstance(carrier.get(TRACEPARENT), str):
            continue
        try:
            ctx = extract({k: v for k, v in carrier.items() if k in (TRACEPARENT, TRACESTATE) and isinstance(v, str)})
        except (ValueError, TypeError):
            continue
        if trace.get_current_span(ctx).get_span_context().is_valid:
            return ctx
    return None


def trace_id(span: Span | None = None) -> str | None:
    """Hex trace id of `span` (or the current span), None when not tracing."""
    sc = (span or trace.get_current_span()).get_span_context()
    return format(sc.trace_id, "032x") if sc.is_valid else None


def traceparent(span: Span | None = None) -> str | None:
    carrier: dict[str, Any] = {}
    inject_into(carrier, span)
    return carrier.get(TRACEPARENT)


# ----- spans -----

@contextmanager
def span(name: str, *, kind: SpanKind = SpanKind.INTERNAL, parent: Context | None = None,
         **attributes: Any) -> Iterator[Span]:
    """A span that records only the exception's type: exception messages may hold data."""
    with tracer.start_as_current_span(name, context=parent, kind=kind, attributes=attrs(**attributes),
                                      record_exception=False, set_status_on_exception=False) as s:
        try:
            yield s
        except BaseException as e:
            fail(s, getattr(e, "code", None) or type(e).__name__)
            raise


def fail(s: Span, error: str) -> None:
    s.set_attribute("error.type", str(error)[:80])
    s.set_status(Status(StatusCode.ERROR))


def record_llm(s: Span, model: str, reply: Any, messages: list[dict] | None = None) -> None:
    s.set_attribute("gen_ai.request.model", model)
    s.set_attribute("gen_ai.usage.input_tokens", int(getattr(reply, "input_tokens", 0) or 0))
    s.set_attribute("gen_ai.usage.output_tokens", int(getattr(reply, "output_tokens", 0) or 0))
    s.set_attribute("opsmesh.llm.tokens", int(getattr(reply, "tokens", 0) or 0))
    s.set_attribute("opsmesh.llm.tool_calls", len(getattr(reply, "tool_calls", None) or []))
    if capture_prompts() and messages is not None:
        s.add_event("gen_ai.prompt", {"content": _clip(messages)})
        s.add_event("gen_ai.completion", {"content": _clip({"text": getattr(reply, "text", ""),
                                                            "tool_calls": [c.name for c in reply.tool_calls]})})


def _clip(value: Any) -> str:
    text = json.dumps(value, default=str, ensure_ascii=False)
    return text if len(text) <= PROMPT_LIMIT else text[:PROMPT_LIMIT] + "...(truncated)"
