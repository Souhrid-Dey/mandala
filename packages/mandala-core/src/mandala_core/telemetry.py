"""Secret-safe OpenTelemetry setup and 4 KB span attribute sanitization."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any

from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.sdk.trace.sampling import TraceIdRatioBased

from mandala_core.privacy import scan_sensitivity

MAX_ATTRIBUTE_BYTES = 4096  # 4 KB cap across all telemetry attributes.
_TRUNCATION_SUFFIX = "...[truncated]"
_KEY_SPLIT_RE = re.compile(r"[._-]+")

_BLOCKED_KEY_SUBSTRINGS = (
    "prompt",
    "objective",
    "content",
    "body",
    "authorization",
    "api_key",
    "apikey",
    "secret",
    "password",
)
_BLOCKED_KEY_SEGMENTS = frozenset({"token"})

_SENSITIVE_ALLOWLIST_KEYS = frozenset(
    {
        "task_id",
        "trace_id",
        "parent_task_id",
        "agent_id",
        "execution_lane",
        "sensitivity",
        "scope",
        "provider",
        "model_alias",
        "status",
        "hook",
        "reason",
        "step",
        "attempt",
        "duration_ms",
        "latency_ms",
        "http.status_code",
        "status_code",
        "error_type",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "est_tokens",
        "bytes",
        "offloaded",
        "reconciled",
        "warned",
        "council_mode",
        "schema_version",
    }
)


def truncate_attribute(value: str, max_bytes: int = MAX_ATTRIBUTE_BYTES) -> str:
    """Truncate `value` safely on UTF-8 codepoint boundaries keeping total <= `max_bytes`."""
    if max_bytes <= 0:
        return ""
    encoded = value.encode("utf-8")
    if len(encoded) <= max_bytes:
        return value
    suffix_bytes = _TRUNCATION_SUFFIX.encode("utf-8")
    if max_bytes <= len(suffix_bytes):
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - len(suffix_bytes)
    head = encoded[:budget].decode("utf-8", errors="ignore")
    return f"{head}{_TRUNCATION_SUFFIX}"


def _contains_string(value: Any) -> bool:
    stack: list[Any] = [value]
    seen: set[int] = set()
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            return True
        if isinstance(current, Mapping):
            obj_id = id(current)
            if obj_id not in seen:
                seen.add(obj_id)
                stack.extend(current.values())
        elif isinstance(current, (list, tuple, set, frozenset)):
            obj_id = id(current)
            if obj_id not in seen:
                seen.add(obj_id)
                stack.extend(current)
    return False


def _is_blocked_key(key: str, value: Any) -> bool:
    lower = key.lower()
    if any(sub in lower for sub in _BLOCKED_KEY_SUBSTRINGS):
        return True
    parts = _KEY_SPLIT_RE.split(lower)
    if any(part in _BLOCKED_KEY_SEGMENTS for part in parts):
        return True
    if "api" in parts and "key" in parts:
        return True
    if "token" in lower and _contains_string(value):
        return True
    return False


def _sanitize_string(value: str) -> str:
    report = scan_sensitivity(value)
    cleaned = report.redacted_text if report.level == "sensitive" else value
    return truncate_attribute(cleaned, MAX_ATTRIBUTE_BYTES)


def safe_span_attributes(
    attrs: Mapping[str, Any],
    *,
    sensitive: bool = False,
) -> dict[str, Any]:
    """Drop prompt/secret keys, redact PII/secrets in strings, and truncate to 4 KB UTF-8."""
    sanitized: dict[str, Any] = {}
    for key, value in attrs.items():
        if value is None or _is_blocked_key(key, value):
            continue
        lower_key = key.lower()
        is_allowlisted = lower_key in _SENSITIVE_ALLOWLIST_KEYS

        if isinstance(value, str):
            if sensitive and not is_allowlisted:
                continue
            sanitized[key] = _sanitize_string(value)
        elif isinstance(value, (bool, int, float)):
            sanitized[key] = value
        elif isinstance(value, (list, tuple)):
            if sensitive and not is_allowlisted:
                continue
            cleaned_seq: list[str | bool | int | float] = []
            for item in value:
                if isinstance(item, str):
                    cleaned_seq.append(_sanitize_string(item))
                elif isinstance(item, (bool, int, float)):
                    cleaned_seq.append(item)
            sanitized[key] = cleaned_seq
    return sanitized


def parse_otlp_headers(raw_headers: str) -> dict[str, str]:
    """Parse `k=v,k2=v2` OTLP header strings while preserving `=` inside Base64 values."""
    headers: dict[str, str] = {}
    if not raw_headers or not raw_headers.strip():
        return headers
    for entry in raw_headers.split(","):
        stripped = entry.strip()
        if not stripped:
            continue
        if "=" not in stripped:
            raise ValueError("Invalid OTLP header entry: missing '=' delimiter.")
        key, value = stripped.split("=", 1)
        clean_key = key.strip()
        clean_value = value.strip()
        if not clean_key or "\r" in clean_key or "\n" in clean_key:
            raise ValueError("Invalid OTLP header name.")
        if "\r" in clean_value or "\n" in clean_value:
            raise ValueError("Invalid OTLP header value.")
        headers[clean_key] = clean_value
    return headers


def init_telemetry(
    service_name: str,
    *,
    endpoint: str = "",
    headers: str = "",
    sampler_arg: float = 1.0,
) -> TracerProvider:
    """Configure an OTel `TracerProvider`, attaching OTLP export only when `endpoint` is set."""
    if not (0.0 <= sampler_arg <= 1.0):
        raise ValueError("sampler_arg must be between 0.0 and 1.0.")
    resource = Resource.create({"service.name": service_name})
    sampler = TraceIdRatioBased(sampler_arg)
    provider = TracerProvider(resource=resource, sampler=sampler)

    clean_endpoint = endpoint.strip()
    if clean_endpoint:
        parsed_headers = parse_otlp_headers(headers) if headers.strip() else None
        exporter = OTLPSpanExporter(endpoint=clean_endpoint, headers=parsed_headers)
        provider.add_span_processor(BatchSpanProcessor(exporter))

    return provider
