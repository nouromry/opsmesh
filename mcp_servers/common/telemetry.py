"""Tracing for the MCP servers: install an OTLP exporter when OTEL_EXPORTER_OTLP_ENDPOINT is set.

The MCP SDK already opens a server span per request, as a child of the traceparent in the request's
`_meta`, and names it after the tool. Nothing else is recorded here: arguments, results and log lines
never go into a span. Same behaviour as agents/common/telemetry.setup (that package is not in this image).
"""

from __future__ import annotations

import os

_configured = False


def setup(service: str) -> bool:
    global _configured
    if _configured:
        return True
    if not (os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT") or os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")) \
            or os.getenv("OTEL_SDK_DISABLED", "").lower() == "true":
        return False
    from opentelemetry import trace
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    name = os.getenv("OTEL_SERVICE_NAME") or service
    provider = TracerProvider(resource=Resource.create({"service.name": name, "service.namespace": "opsmesh"}))
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(timeout=5), max_queue_size=512,
                                                   schedule_delay_millis=1000, export_timeout_millis=5000))
    trace.set_tracer_provider(provider)
    _configured = True
    return True
