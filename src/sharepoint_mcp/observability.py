"""Prometheus metrics and OpenTelemetry tracing."""

from __future__ import annotations

import logging
import os

from opentelemetry import trace
from prometheus_client import Counter, Histogram, start_http_server

logger = logging.getLogger(__name__)

tracer = trace.get_tracer("sharepoint_mcp")

TOOL_LATENCY = Histogram(
    "mcp_tool_duration_seconds",
    "Latency of MCP tool calls",
    ["tool", "status"],
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30, 60),
)
GRAPH_REQUESTS = Counter(
    "graph_requests_total", "Requests sent to Microsoft Graph", ["status"]
)
GRAPH_THROTTLED = Counter(
    "graph_throttled_total", "Graph responses with 429 or 503", ["status"]
)
GRAPH_LATENCY = Histogram(
    "graph_request_duration_seconds",
    "Latency of single Graph HTTP requests",
    buckets=(0.05, 0.1, 0.25, 0.5, 1, 2, 5, 10, 30),
)
TOKEN_CACHE = Counter(
    "obo_token_cache_requests_total", "OBO token cache lookups", ["result"]
)
AUTH_FAILURES = Counter(
    "mcp_auth_failures_total", "Rejected incoming requests", ["reason"]
)
RATE_LIMITED = Counter("mcp_rate_limited_total", "Tool calls rejected by the per-user limit")


def start_metrics_server(port: int, host: str = "0.0.0.0") -> None:
    if port <= 0:
        return
    start_http_server(port, addr=host)
    logger.info("prometheus metrics on %s:%s/metrics", host, port)


def setup_tracing() -> None:
    """Enable OTLP export only when the standard OTEL endpoint env is set."""
    if not (
        os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
        or os.getenv("OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")
    ):
        return
    from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
    from opentelemetry.sdk.resources import Resource
    from opentelemetry.sdk.trace import TracerProvider
    from opentelemetry.sdk.trace.export import BatchSpanProcessor

    provider = TracerProvider(
        resource=Resource.create(
            {"service.name": os.getenv("OTEL_SERVICE_NAME", "mcp-sharepoint")}
        )
    )
    provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter()))
    trace.set_tracer_provider(provider)
    logger.info("opentelemetry tracing enabled")
