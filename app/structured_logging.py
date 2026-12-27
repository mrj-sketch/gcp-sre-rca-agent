# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Dedicated structured JSON logging pipeline built on ``structlog`` + OpenTelemetry.

Automatically enriches every structured event with:
- Google Cloud Logging ``severity`` (mapped from Python/structlog level)
- ISO-8601 UTC ``timestamp``
- Active OpenTelemetry ``trace_id``, ``span_id``, and ``logging.googleapis.com/spanId``
- Automatic credential/token redaction across string fields
"""

from __future__ import annotations

import logging
import os
import sys
from typing import Any

import structlog
from opentelemetry import trace

from app.safety_plugin import scrub_sensitive_text

_CONFIGURED = False


def _inject_gcp_severity(
    logger: Any, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Maps structlog method/level names to Google Cloud Logging ``severity``."""
    del logger
    level = str(event_dict.pop("level", method_name)).upper()
    mapping = {
        "WARN": "WARNING",
        "FATAL": "CRITICAL",
        "EXCEPTION": "ERROR",
    }
    event_dict["severity"] = mapping.get(level, level)
    return event_dict


def _inject_otel_trace_context(
    logger: Any, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Binds active OpenTelemetry trace and span identifiers for Cloud Trace correlation."""
    del logger, method_name
    span = trace.get_current_span()
    ctx = span.get_span_context() if span is not None else None
    if ctx is not None and ctx.is_valid:
        trace_hex = format(ctx.trace_id, "032x")
        span_hex = format(ctx.span_id, "016x")
        event_dict["otel_trace_id"] = trace_hex
        event_dict["otel_span_id"] = span_hex
        event_dict["logging.googleapis.com/spanId"] = span_hex
        event_dict["logging.googleapis.com/traceSampled"] = bool(
            ctx.trace_flags.sampled
        )
        project = os.environ.get("GOOGLE_CLOUD_PROJECT", "").strip()
        if project and project not in ("your-gcp-project-id", "YOUR_PROJECT_ID"):
            event_dict["logging.googleapis.com/trace"] = (
                f"projects/{project}/traces/{trace_hex}"
            )
    return event_dict


def _redact_sensitive_fields(
    logger: Any, method_name: str, event_dict: dict[str, Any]
) -> dict[str, Any]:
    """Scrubs accidental secrets from string values before JSON serialization."""
    del logger, method_name
    for key, val in list(event_dict.items()):
        if isinstance(val, str):
            cleaned, changed = scrub_sensitive_text(val)
            if changed:
                event_dict[key] = cleaned
    return event_dict


def configure_structured_logging() -> None:
    """Configures process-wide ``structlog`` JSON rendering once."""
    global _CONFIGURED
    if _CONFIGURED:
        return

    logging.basicConfig(
        format="%(message)s",
        stream=sys.stdout,
        level=logging.INFO,
    )

    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            _inject_gcp_severity,
            structlog.processors.TimeStamper(fmt="iso", utc=True, key="timestamp"),
            _inject_otel_trace_context,
            _redact_sensitive_fields,
            structlog.processors.StackInfoRenderer(),
            structlog.processors.format_exc_info,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(logging.INFO),
        logger_factory=structlog.PrintLoggerFactory(file=sys.stdout),
        cache_logger_on_first_use=True,
    )
    _CONFIGURED = True


def get_sre_logger(
    component: str = "gcp_sre_rca_agent",
) -> structlog.stdlib.BoundLogger:
    """Returns a structured JSON logger bound to the given component name."""
    configure_structured_logging()
    return structlog.get_logger().bind(component=component)
