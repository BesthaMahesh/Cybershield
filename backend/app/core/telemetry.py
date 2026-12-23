from collections import deque
import time
from typing import Any, Deque, Dict, Optional, Tuple
from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor

from backend.app.core.config import settings

_resource = Resource.create({"service.name": "cybershield-soc"})
tracer_provider = TracerProvider(resource=_resource)

if settings.OTEL_EXPORTER_OTLP_ENDPOINT:
    try:
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        exporter = OTLPSpanExporter(endpoint=settings.OTEL_EXPORTER_OTLP_ENDPOINT)
        tracer_provider.add_span_processor(BatchSpanProcessor(exporter))
    except Exception:
        pass

try:
    trace.set_tracer_provider(tracer_provider)
except Exception:
    pass

tracer = tracer_provider.get_tracer("cybershield.telemetry")

# Rolling window of recent HTTP request timings (timestamp, duration_ms, method, path, status_code)
_REQUEST_TIMINGS: Deque[Tuple[float, float, str, str, int]] = deque(maxlen=2000)


def record_http_request(duration_ms: float, method: str, path: str, status_code: int) -> None:
    _REQUEST_TIMINGS.append((time.time(), float(duration_ms), method, path, int(status_code)))


def reset_http_timings() -> None:
    _REQUEST_TIMINGS.clear()


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(round((pct / 100.0) * (len(sorted_vals) - 1)))))
    return round(sorted_vals[idx], 2)


def get_request_latency_stats() -> Dict[str, Any]:
    if not _REQUEST_TIMINGS:
        return {
            "sample_count": 0,
            "p50_ms": 0.0,
            "p95_ms": 0.0,
            "p99_ms": 0.0,
            "throughput_rps": 0.0,
        }
    durations = sorted(item[1] for item in _REQUEST_TIMINGS)
    now = time.time()
    recent_60s = sum(1 for item in _REQUEST_TIMINGS if item[0] >= now - 60.0)
    return {
        "sample_count": len(durations),
        "p50_ms": _percentile(durations, 50),
        "p95_ms": _percentile(durations, 95),
        "p99_ms": _percentile(durations, 99),
        "throughput_rps": round(recent_60s / 60.0, 3),
    }


def get_langfuse_client() -> Optional[Any]:
    if not (settings.LANGFUSE_PUBLIC_KEY and settings.LANGFUSE_SECRET_KEY):
        return None
    try:
        from langfuse import Langfuse
        return Langfuse(
            public_key=settings.LANGFUSE_PUBLIC_KEY,
            secret_key=settings.LANGFUSE_SECRET_KEY,
            host=settings.LANGFUSE_HOST or "https://cloud.langfuse.com",
        )
    except Exception:
        return None


langfuse_client = get_langfuse_client()


def emit_genai_span(
    purpose: str,
    provider: str,
    model: str,
    input_tokens: int,
    output_tokens: int,
    status: str,
    latency_ms: float,
    request_id: str,
    error_type: Optional[str] = None,
) -> None:
    attrs: Dict[str, Any] = {
        "gen_ai.system": provider,
        "gen_ai.request.model": model,
        "gen_ai.usage.input_tokens": int(input_tokens),
        "gen_ai.usage.output_tokens": int(output_tokens),
        "cybershield.purpose": purpose,
        "cybershield.status": status,
        "cybershield.latency_ms": float(latency_ms),
        "cybershield.request_id": request_id,
    }
    if error_type:
        attrs["error.type"] = error_type

    with tracer.start_as_current_span(f"llm.{purpose}") as span:
        for k, v in attrs.items():
            span.set_attribute(k, v)

    if langfuse_client is not None:
        try:
            langfuse_client.trace(
                name=f"llm.{purpose}",
                id=request_id,
                metadata=attrs,
            )
        except Exception:
            pass
