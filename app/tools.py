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

"""Cross-project GCP diagnostic, architecture ingestion, and RCA artifact tools."""

from __future__ import annotations

import datetime
from typing import Any

from google.adk.tools import ToolContext
from google.genai import types
from opentelemetry import trace

from app.safety_plugin import scrub_sensitive_text
from app.structured_logging import get_sre_logger
from app.telemetry_store import (
    DEFAULT_ARCHITECTURE_DOC,
    PROJECTS_CATALOG,
    SIMULATION_PRESETS,
    correlate_trace_store,
    get_resource_health_store,
    get_telemetry_mode,
    inject_simulated_incident,
    query_logs_store,
)

tracer = trace.get_tracer("gcp_sre_rca_agent.tools")
tools_logger = get_sre_logger("gcp_sre_rca_agent.tools")


async def ingest_architecture_doc(
    title: str,
    architecture_content: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Saves a user-provided system architecture document into persistent session state and ADK Artifacts.

    Args:
        title: Short title for the system architecture (e.g., 'Payments Hub-and-Spoke Topology').
        architecture_content: Markdown, Terraform, or plain-text description of projects, services, and dependencies.
    """
    with tracer.start_as_current_span("sre.ingest_architecture_doc") as span:
        clean_content = (architecture_content or "").strip()
        clean_title = (title or "System Architecture").strip()
        if not clean_content:
            return {
                "status": "error",
                "message": "Architecture content is empty: ask the user to paste or attach their architecture document.",
            }

        sanitized, redacted = scrub_sensitive_text(clean_content)
        previous_title = tool_context.state.get("user:system_architecture_title")
        tools_logger.info(
            "architecture_mutation_intent",
            audit_stage="pre_execution_intent",
            title=clean_title,
            previous_architecture_title=previous_title,
            payload_bytes=len(clean_content),
        )
        doc_markdown = f"# {clean_title}\n\n{sanitized}"
        tool_context.state["user:system_architecture"] = doc_markdown
        tool_context.state["user:system_architecture_title"] = clean_title

        artifact_version: int | None = None
        try:
            artifact_part = types.Part.from_bytes(
                data=doc_markdown.encode("utf-8"),
                mime_type="text/markdown",
            )
            artifact_version = await tool_context.save_artifact(
                filename="user:system_architecture.md",
                artifact=artifact_part,
            )
        except ValueError:
            # Artifact service may be unset in minimal unit test runners
            artifact_version = None

        span.set_attribute("sre.architecture.title", clean_title)
        span.set_attribute("sre.architecture.bytes", len(doc_markdown))
        tools_logger.info(
            "architecture_mutation_outcome",
            audit_stage="post_execution_outcome",
            title=clean_title,
            artifact_filename="user:system_architecture.md",
            artifact_version=artifact_version,
            secrets_redacted=redacted,
            outcome_status="persisted",
        )
        return {
            "status": "success",
            "title": clean_title,
            "artifact_filename": "user:system_architecture.md",
            "artifact_version": artifact_version,
            "secrets_redacted": redacted,
            "message": f"Architecture '{clean_title}' stored persistently across sessions.",
        }


def list_monitored_projects(tool_context: ToolContext) -> dict[str, Any]:
    """Lists all monitored GCP projects, hosted services, and any stored user architecture document."""
    with tracer.start_as_current_span("sre.list_monitored_projects") as span:
        arch = (
            tool_context.state.get("user:system_architecture")
            or DEFAULT_ARCHITECTURE_DOC
        )
        span.set_attribute("sre.telemetry_mode", get_telemetry_mode())
        return {
            "status": "success",
            "telemetry_mode": get_telemetry_mode(),
            "projects": list(PROJECTS_CATALOG.values()),
            "available_incident_simulations": list(SIMULATION_PRESETS.keys()),
            "architecture_context_summary": arch[:1500],
        }


def query_project_logs(
    project_id: str,
    service_or_resource: str = "",
    severity: str = "",
    query_filter: str = "",
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Queries logs in a specific GCP project across Cloud Run, GKE, GCE, Cloud SQL, or Firestore.

    Args:
        project_id: Target GCP project ID (e.g., 'acme-edge-prod', 'acme-compute-prod', 'acme-data-prod').
        service_or_resource: Optional service or resource type filter (e.g., 'checkout-api', 'orders-pg-prod').
        severity: Optional minimum log severity ('INFO', 'WARNING', 'ERROR', 'CRITICAL').
        query_filter: Optional substring or trace_id filter (e.g., 'trace-9941a', 'PERMISSION_DENIED').
    """
    with tracer.start_as_current_span("sre.query_project_logs") as span:
        span.set_attribute("gcp.project_id", project_id or "")
        span.set_attribute("sre.service_filter", service_or_resource or "")
        span.set_attribute("sre.severity_filter", severity or "")
        result = query_logs_store(
            project_id=project_id,
            service_or_resource=service_or_resource,
            severity=severity,
            query_filter=query_filter,
        )
        span.set_attribute("sre.result_status", result.get("status", "unknown"))
        tools_logger.info(
            "sre_tool_query_project_logs",
            project_id=project_id,
            service_or_resource=service_or_resource,
            severity=severity,
            result_status=result.get("status", "unknown"),
        )
        if tool_context is not None and result.get("status") == "success":
            queried = list(tool_context.state.get("temp:queried_projects") or [])
            if project_id not in queried:
                queried.append(project_id)
                tool_context.state["temp:queried_projects"] = queried
        return result


def inspect_resource_health(
    project_id: str,
    resource_type: str = "",
    resource_name: str = "",
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Inspects health metrics, saturation, replica counts, and IAM bindings for a GCP resource.

    Args:
        project_id: Target GCP project ID (e.g., 'acme-edge-prod', 'acme-compute-prod', 'acme-data-prod').
        resource_type: Optional resource type ('cloud_run_revision', 'k8s_container', 'gce_instance', 'cloudsql_database', 'firestore_database').
        resource_name: Optional specific resource name (e.g., 'orders-pg-prod', 'order-batch-sync', 'recommendation-worker').
    """
    del tool_context
    with tracer.start_as_current_span("sre.inspect_resource_health") as span:
        span.set_attribute("gcp.project_id", project_id or "")
        span.set_attribute("sre.resource_name", resource_name or "")
        return get_resource_health_store(
            project_id=project_id,
            resource_type=resource_type,
            resource_name=resource_name,
        )


def correlate_cross_project_trace(
    trace_id: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Correlates a distributed request trace_id across multiple GCP projects to locate the failing hop.

    Args:
        trace_id: Distributed trace identifier (e.g., 'trace-9941a', 'trace-8820b', 'trace-7715c').
    """
    with tracer.start_as_current_span("sre.correlate_cross_project_trace") as span:
        span.set_attribute("sre.trace_id", trace_id or "")
        result = correlate_trace_store(trace_id=trace_id)
        if tool_context is not None and result.get("status") == "success":
            tool_context.state["temp:last_correlated_trace"] = result
        return result


def trigger_incident_simulation(
    scenario_id: str,
    tool_context: ToolContext | None = None,
) -> dict[str, Any]:
    """Injects a synthetic multi-project GCP incident burst for testing without breaking real infrastructure.

    Args:
        scenario_id: Preset ID ('db_pool_exhaustion', 'cross_project_iam', or 'gke_oom_crashloop').
    """
    del tool_context
    with tracer.start_as_current_span("sre.trigger_incident_simulation") as span:
        span.set_attribute("sre.scenario_id", scenario_id or "")
        tools_logger.info(
            "simulation_mutation_intent",
            audit_stage="pre_execution_intent",
            scenario_id=scenario_id,
        )
        result = inject_simulated_incident(scenario_id=scenario_id)
        tools_logger.info(
            "simulation_mutation_outcome",
            audit_stage="post_execution_outcome",
            scenario_id=scenario_id,
            outcome_status=result.get("status", "unknown"),
            injected_log_count=result.get("injected_log_count", 0),
        )
        return result


async def save_official_rca_artifact(
    incident_id: str,
    rca_markdown: str,
    severity: str,
    summary: str,
    tool_context: ToolContext,
) -> dict[str, Any]:
    """Saves a formatted Official Google-SRE-Style RCA report as a persistent downloadable ADK Artifact.

    Args:
        incident_id: Unique incident identifier (e.g., 'INC-2026-001').
        rca_markdown: Complete Markdown postmortem report.
        severity: Incident severity ('SEV-1', 'SEV-2', or 'SEV-3').
        summary: One-line root-cause summary.
    """
    clean_id = (incident_id or "").strip().upper()
    clean_md = (rca_markdown or "").strip()
    if not clean_id or not clean_md:
        return {
            "status": "error",
            "message": "Both incident_id and rca_markdown are required to save an Official RCA artifact.",
        }

    sanitized_md, _ = scrub_sensitive_text(clean_md)
    filename = f"user:RCA-{clean_id}.md"
    tools_logger.info(
        "rca_artifact_mutation_intent",
        audit_stage="pre_execution_intent",
        incident_id=clean_id,
        severity=severity,
        target_artifact=filename,
    )
    version: int | None = None
    try:
        part = types.Part.from_bytes(
            data=sanitized_md.encode("utf-8"),
            mime_type="text/markdown",
        )
        version = await tool_context.save_artifact(filename=filename, artifact=part)
    except ValueError:
        version = None

    recent = list(tool_context.state.get("user:recent_rcas") or [])
    recent.append(
        {
            "incident_id": clean_id,
            "severity": severity,
            "summary": summary,
            "artifact_filename": filename,
            "created_at": datetime.datetime.now(datetime.UTC).isoformat(),
        }
    )
    tool_context.state["user:recent_rcas"] = recent[-20:]
    tool_context.state["user:latest_rca_markdown"] = sanitized_md
    tools_logger.info(
        "rca_artifact_mutation_outcome",
        audit_stage="post_execution_outcome",
        incident_id=clean_id,
        severity=severity,
        artifact_filename=filename,
        artifact_version=version,
        outcome_status="saved",
    )

    return {
        "status": "success",
        "incident_id": clean_id,
        "artifact_filename": filename,
        "artifact_version": version,
    }
