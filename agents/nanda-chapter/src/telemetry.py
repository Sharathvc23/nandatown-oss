"""OpenTelemetry for the chapter agent: traces and logs, exported where the runtime says.

The runtime injects the standard variables at deploy (``OTEL_EXPORTER_OTLP_ENDPOINT``,
``OTEL_EXPORTER_OTLP_PROTOCOL``, ``OTEL_SERVICE_NAME``, ``OTEL_RESOURCE_ATTRIBUTES``),
so nothing here names a collector. With no endpoint, spans are still made and trace
context still propagates (the router needs the flow's ``traceparent``); they just go
nowhere, and the startup log says so.

Unlike the template agents this is not best-effort. The packages are pinned in
``requirements.txt``; one that fails to import is a broken image, and a broken image
should not start looking healthy while exporting nothing.
"""

from __future__ import annotations

import logging
import os

from opentelemetry import propagate, trace
from opentelemetry.exporter.otlp.proto.grpc.log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.httpx import HTTPXClientInstrumentor
from opentelemetry.instrumentation.openai_v2 import OpenAIInstrumentor
from opentelemetry.instrumentation.starlette import StarletteInstrumentor
from opentelemetry.instrumentation.logging.handler import LoggingHandler
from opentelemetry.sdk.logs import LoggerProvider
from opentelemetry.sdk.logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor, SpanExporter
from opentelemetry.trace import Tracer

TRACER_NAME = "nanda-chapter"
# The only exporter shipped in the image. The runtime injects grpc by default.
SUPPORTED_PROTOCOL = "grpc"


def _exporter_endpoint() -> str | None:
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if not endpoint:
        return None
    protocol = os.environ.get("OTEL_EXPORTER_OTLP_PROTOCOL", SUPPORTED_PROTOCOL).strip()
    if protocol != SUPPORTED_PROTOCOL:
        raise SystemExit(f"OTEL_EXPORTER_OTLP_PROTOCOL={protocol!r}: this image ships"
                         f" only the {SUPPORTED_PROTOCOL} exporter")
    return endpoint


def init_telemetry(span_exporter: SpanExporter | None = None) -> str:
    """Install the tracer and logger providers and instrument httpx and OpenAI.

    Returns a one-line description of where telemetry goes, for the startup log.
    ``span_exporter`` replaces the OTLP one; tests pass an in-memory exporter.
    """
    # Reads OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES (agent.id, tenant.id, ...).
    resource = Resource.create()
    tracer_provider = TracerProvider(resource=resource)
    endpoint = _exporter_endpoint()
    if span_exporter is not None:
        tracer_provider.add_span_processor(BatchSpanProcessor(span_exporter))
        where = "spans to a supplied exporter"
    elif endpoint:
        insecure = endpoint.startswith("http://")
        tracer_provider.add_span_processor(BatchSpanProcessor(
            OTLPSpanExporter(endpoint=endpoint, insecure=insecure)))
        logger_provider = LoggerProvider(resource=resource)
        logger_provider.add_log_record_processor(BatchLogRecordProcessor(
            OTLPLogExporter(endpoint=endpoint, insecure=insecure)))
        logging.getLogger().addHandler(
            LoggingHandler(level=logging.INFO, logger_provider=logger_provider))
        where = f"traces and logs to {endpoint}"
    else:
        where = "export off: OTEL_EXPORTER_OTLP_ENDPOINT is unset"
    trace.set_tracer_provider(tracer_provider)
    HTTPXClientInstrumentor().instrument()
    OpenAIInstrumentor().instrument()
    return where


def instrument_app(app) -> None:
    """Server spans for every request, parented on the caller's ``traceparent``."""
    StarletteInstrumentor.instrument_app(app)


def tracer() -> Tracer:
    return trace.get_tracer(TRACER_NAME)


def answer_span(trace_headers: dict[str, str], *, streaming: bool, method: str | None):
    """The span around one answer, parented on the inbound trace context.

    Parented explicitly from the request's own headers rather than the ambient context,
    so the span joins the runtime's flow even where the SDK runs the executor in a task
    that did not inherit the server span.
    """
    return tracer().start_as_current_span(
        "chapter.answer", context=propagate.extract(trace_headers),
        kind=trace.SpanKind.INTERNAL,
        attributes={"chapter.streaming": streaming, "a2a.method": method or "unknown"})
