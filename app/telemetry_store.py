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

"""Dual-mode multi-project GCP telemetry store and 1-click Incident Simulator.

Supports two backends controlled by ``TELEMETRY_MODE``:
- ``synthetic`` (default): Safe, deterministic multi-project GCP logs, metrics,
  and cross-project traces for local development, CI, and public evaluation.
- ``gcp``: Live queries against ``google.cloud.logging`` across configured GCP
  projects using Application Default Credentials / Workload Identity.
"""

from __future__ import annotations

import copy
import datetime
import os
from typing import Any

DEFAULT_ARCHITECTURE_DOC = """# Acme Commerce Multi-Project GCP Reference Architecture

## Project Topology (Hub-and-Spoke)
1. **`acme-edge-prod` (Edge & Serverless Tier)**
   - `checkout-api` (Cloud Run, `us-central1`, revision `checkout-api-00042-x9k`)
   - Calls `order-service` and `settlement-runner` in `acme-compute-prod` over Shared VPC Internal Load Balancer.
   - SLO: 99.95% availability, p99 latency < 800ms.

2. **`acme-compute-prod` (Application & Batch Compute Tier)**
   - `order-worker` (GKE Autopilot cluster `prod-us-central1-gke`, namespace `orders`)
   - `order-batch-sync` (GKE CronJob / Deployment rolled out at `2026-04-12T13:58:00Z`)
   - `settlement-runner` (Compute Engine MIG `settlement-mig-us-c1`, SA `settlement-sa@acme-compute-prod.iam.gserviceaccount.com`)
   - `recommendation-worker` (GKE Deployment, namespace `ml-serving`, memory limit `512Mi`)

3. **`acme-data-prod` (Stateful Data & Ledger Tier)**
   - `orders-pg-prod` (Cloud SQL for PostgreSQL 16, `max_connections=100`, private IP `10.24.0.15`)
   - `settlement-ledger` (Cloud Firestore Native database `(default)`)
"""

PROJECTS_CATALOG: dict[str, dict[str, Any]] = {
    "acme-edge-prod": {
        "project_id": "acme-edge-prod",
        "tier": "edge-serverless",
        "region": "us-central1",
        "services": [
            {"name": "checkout-api", "type": "cloud_run_revision", "slo": "99.95%"},
        ],
    },
    "acme-compute-prod": {
        "project_id": "acme-compute-prod",
        "tier": "compute-gke-gce",
        "region": "us-central1",
        "services": [
            {
                "name": "order-worker",
                "type": "k8s_container",
                "cluster": "prod-us-central1-gke",
            },
            {
                "name": "order-batch-sync",
                "type": "k8s_container",
                "cluster": "prod-us-central1-gke",
            },
            {
                "name": "settlement-runner",
                "type": "gce_instance",
                "mig": "settlement-mig-us-c1",
            },
            {
                "name": "recommendation-worker",
                "type": "k8s_container",
                "cluster": "prod-us-central1-gke",
            },
        ],
    },
    "acme-data-prod": {
        "project_id": "acme-data-prod",
        "tier": "stateful-data",
        "region": "us-central1",
        "services": [
            {
                "name": "orders-pg-prod",
                "type": "cloudsql_database",
                "engine": "POSTGRES_16",
            },
            {
                "name": "settlement-ledger",
                "type": "firestore_database",
                "mode": "NATIVE",
            },
        ],
    },
}

_BASE_LOGS: list[dict[str, Any]] = [
    # Scenario 1: INC-2026-001 — Cross-project Cloud SQL connection pool exhaustion (trace-9941a)
    {
        "timestamp": "2026-04-12T13:58:12Z",
        "project_id": "acme-compute-prod",
        "service": "order-batch-sync",
        "resource_type": "k8s_container",
        "severity": "INFO",
        "trace_id": "trace-deploy-001",
        "message": "Deployed image gcr.io/acme-compute-prod/order-batch-sync:v2.4.0 with 12 replicas and direct psycopg2 connections (pool_size=10 per replica, PgBouncer disabled).",
    },
    {
        "timestamp": "2026-04-12T14:01:54Z",
        "project_id": "acme-data-prod",
        "service": "orders-pg-prod",
        "resource_type": "cloudsql_database",
        "severity": "CRITICAL",
        "trace_id": "trace-9941a",
        "message": "FATAL: remaining connection slots are reserved for non-replication superuser connections (active_connections=100, max_connections=100). Top client: order-batch-sync (88 connections).",
    },
    {
        "timestamp": "2026-04-12T14:01:55Z",
        "project_id": "acme-compute-prod",
        "service": "order-worker",
        "resource_type": "k8s_container",
        "severity": "ERROR",
        "trace_id": "trace-9941a",
        "message": "sqlalchemy.exc.OperationalError: (psycopg2.OperationalError) connection to server at 10.24.0.15 (acme-data-prod:orders-pg-prod) failed: FATAL: remaining connection slots are reserved.",
    },
    {
        "timestamp": "2026-04-12T14:02:01Z",
        "project_id": "acme-edge-prod",
        "service": "checkout-api",
        "resource_type": "cloud_run_revision",
        "severity": "ERROR",
        "trace_id": "trace-9941a",
        "message": "POST /api/v1/checkout HTTP 503 Service Unavailable — upstream GKE service order-worker (acme-compute-prod) returned 500 DB_POOL_EXHAUSTED after 4120ms.",
    },
    # Scenario 2: INC-2026-002 — Cross-project GCE -> Firestore IAM PERMISSION_DENIED (trace-8820b)
    {
        "timestamp": "2026-04-12T15:10:08Z",
        "project_id": "acme-data-prod",
        "service": "settlement-ledger",
        "resource_type": "firestore_database",
        "severity": "ERROR",
        "trace_id": "trace-8820b",
        "message": "protoPayload.status.code=7 PERMISSION_DENIED: Principal serviceAccount:settlement-sa@acme-compute-prod.iam.gserviceaccount.com lacks permission datastore.entities.create on projects/acme-data-prod/databases/(default).",
    },
    {
        "timestamp": "2026-04-12T15:10:09Z",
        "project_id": "acme-compute-prod",
        "service": "settlement-runner",
        "resource_type": "gce_instance",
        "severity": "ERROR",
        "trace_id": "trace-8820b",
        "message": "google.api_core.exceptions.PermissionDenied: 403 Missing or insufficient permissions writing batch ledger to project acme-data-prod (roles/datastore.user was bound in acme-compute-prod instead of acme-data-prod).",
    },
    # Scenario 3: INC-2026-003 — GKE OOMKilled + Cloud Run 504 timeout (trace-7715c)
    {
        "timestamp": "2026-04-12T16:22:30Z",
        "project_id": "acme-compute-prod",
        "service": "recommendation-worker",
        "resource_type": "k8s_container",
        "severity": "CRITICAL",
        "trace_id": "trace-7715c",
        "message": "Container recommendation-worker terminated with exitCode=137 (OOMKilled): working_set_bytes=548405248 exceeded memory_limit=536870912 (512Mi) after loading unsharded embedding index v3.",
    },
    {
        "timestamp": "2026-04-12T16:22:35Z",
        "project_id": "acme-edge-prod",
        "service": "checkout-api",
        "resource_type": "cloud_run_revision",
        "severity": "WARNING",
        "trace_id": "trace-7715c",
        "message": "GET /api/v1/recommendations HTTP 504 Gateway Timeout — upstream recommendation-worker in acme-compute-prod reset connection during pod CrashLoopBackOff.",
    },
]

_RESOURCE_HEALTH: dict[tuple[str, str], dict[str, Any]] = {
    ("acme-edge-prod", "checkout-api"): {
        "project_id": "acme-edge-prod",
        "resource_name": "checkout-api",
        "resource_type": "cloud_run_revision",
        "active_revision": "checkout-api-00042-x9k",
        "status": "DEGRADED",
        "http_5xx_rate_pct": 18.4,
        "p99_latency_ms": 4250,
        "cpu_utilization_pct": 34.0,
        "memory_utilization_pct": 41.0,
        "notes": "Container CPU/memory healthy; 503/504 errors originate from downstream acme-compute-prod dependencies.",
    },
    ("acme-compute-prod", "order-worker"): {
        "project_id": "acme-compute-prod",
        "resource_name": "order-worker",
        "resource_type": "k8s_container",
        "status": "DEGRADED",
        "ready_replicas": "6/6",
        "restart_count_1h": 2,
        "error_rate_pct": 22.1,
        "notes": "Pods healthy on CPU/RAM but failing DB connection acquisition to acme-data-prod:orders-pg-prod.",
    },
    ("acme-compute-prod", "order-batch-sync"): {
        "project_id": "acme-compute-prod",
        "resource_name": "order-batch-sync",
        "resource_type": "k8s_container",
        "status": "WARNING",
        "ready_replicas": "12/12",
        "deployed_at": "2026-04-12T13:58:12Z",
        "db_connections_held": 88,
        "notes": "v2.4.0 scaled from 2 to 12 replicas without PgBouncer pooling, holding 88 of 100 Postgres connections.",
    },
    ("acme-data-prod", "orders-pg-prod"): {
        "project_id": "acme-data-prod",
        "resource_name": "orders-pg-prod",
        "resource_type": "cloudsql_database",
        "status": "CRITICAL",
        "active_connections": 100,
        "max_connections": 100,
        "cpu_utilization_pct": 68.5,
        "memory_utilization_pct": 61.2,
        "notes": "Connection slots 100% saturated (100/100). Memory headroom supports raising max_connections to 250 after throttling unpooled clients.",
    },
    ("acme-compute-prod", "settlement-runner"): {
        "project_id": "acme-compute-prod",
        "resource_name": "settlement-runner",
        "resource_type": "gce_instance",
        "status": "DEGRADED",
        "service_account": "settlement-sa@acme-compute-prod.iam.gserviceaccount.com",
        "notes": "MIG instances running, but cross-project writes to acme-data-prod Firestore fail with 403 PERMISSION_DENIED.",
    },
    ("acme-data-prod", "settlement-ledger"): {
        "project_id": "acme-data-prod",
        "resource_name": "settlement-ledger",
        "resource_type": "firestore_database",
        "status": "HEALTHY_WITH_AUTH_REJECTIONS",
        "missing_iam_binding": {
            "principal": "serviceAccount:settlement-sa@acme-compute-prod.iam.gserviceaccount.com",
            "missing_role_on_acme_data_prod": "roles/datastore.user",
        },
        "notes": "Database operational; rejecting unauthorized writes from settlement-sa@acme-compute-prod.",
    },
    ("acme-compute-prod", "recommendation-worker"): {
        "project_id": "acme-compute-prod",
        "resource_name": "recommendation-worker",
        "resource_type": "k8s_container",
        "status": "CRASH_LOOP_BACKOFF",
        "ready_replicas": "1/4",
        "restart_count_1h": 19,
        "last_termination_reason": "OOMKilled (exitCode 137)",
        "memory_limit": "512Mi",
        "peak_working_set": "523Mi",
    },
}

_TRACES: dict[str, list[dict[str, Any]]] = {
    "trace-9941a": [
        {
            "hop": 1,
            "project_id": "acme-edge-prod",
            "service": "checkout-api",
            "resource_type": "cloud_run_revision",
            "operation": "POST /api/v1/checkout",
            "status": "503 Service Unavailable",
            "latency_ms": 4125,
        },
        {
            "hop": 2,
            "project_id": "acme-compute-prod",
            "service": "order-worker",
            "resource_type": "k8s_container",
            "operation": "gRPC OrderService/CreateOrder",
            "status": "500 INTERNAL (DB_POOL_EXHAUSTED)",
            "latency_ms": 4090,
        },
        {
            "hop": 3,
            "project_id": "acme-data-prod",
            "service": "orders-pg-prod",
            "resource_type": "cloudsql_database",
            "operation": "TCP connect 10.24.0.15:5432",
            "status": "FATAL 53300: too_many_connections (100/100)",
            "latency_ms": 4050,
        },
    ],
    "trace-8820b": [
        {
            "hop": 1,
            "project_id": "acme-compute-prod",
            "service": "settlement-runner",
            "resource_type": "gce_instance",
            "operation": "WriteSettlementBatch",
            "status": "403 PERMISSION_DENIED",
            "latency_ms": 84,
        },
        {
            "hop": 2,
            "project_id": "acme-data-prod",
            "service": "settlement-ledger",
            "resource_type": "firestore_database",
            "operation": "google.firestore.v1.Firestore/Commit",
            "status": "PERMISSION_DENIED (missing roles/datastore.user on acme-data-prod)",
            "latency_ms": 39,
        },
    ],
    "trace-7715c": [
        {
            "hop": 1,
            "project_id": "acme-edge-prod",
            "service": "checkout-api",
            "resource_type": "cloud_run_revision",
            "operation": "GET /api/v1/recommendations",
            "status": "504 Gateway Timeout",
            "latency_ms": 3000,
        },
        {
            "hop": 2,
            "project_id": "acme-compute-prod",
            "service": "recommendation-worker",
            "resource_type": "k8s_container",
            "operation": "gRPC RecommendationService/Rank",
            "status": "UNAVAILABLE — Pod OOMKilled (exitCode 137, limit 512Mi)",
            "latency_ms": 2980,
        },
    ],
}

SIMULATION_PRESETS: dict[str, dict[str, Any]] = {
    "db_pool_exhaustion": {
        "scenario_id": "db_pool_exhaustion",
        "incident_id": "INC-2026-001",
        "title": "Checkout 503 Outage — Cross-Project Cloud SQL Connection Exhaustion",
        "trace_id": "trace-9941a",
        "suggested_prompt": (
            "Checkout requests in acme-edge-prod (checkout-api) are failing with HTTP 503 "
            "on trace-9941a while order-worker pods in acme-compute-prod report database errors. "
            "Investigate across acme-edge-prod, acme-compute-prod, and acme-data-prod and generate an official SRE RCA."
        ),
        "remediation_prompt": (
            "Investigate the checkout HTTP 503 outage on trace-9941a across acme-edge-prod, "
            "acme-compute-prod, and acme-data-prod, generate an official RCA, and execute a live "
            "remediation to roll back order-batch-sync to v2.3.9 and raise orders-pg-prod max_connections to 250."
        ),
    },
    "cross_project_iam": {
        "scenario_id": "cross_project_iam",
        "incident_id": "INC-2026-002",
        "title": "Settlement Ledger Failure — Cross-Project GCE to Firestore IAM Denied",
        "trace_id": "trace-8820b",
        "suggested_prompt": (
            "Our GCE settlement-runner in acme-compute-prod started failing to write ledger batches "
            "to Firestore in acme-data-prod (trace-8820b). Investigate across projects and produce an official RCA."
        ),
        "remediation_prompt": (
            "Investigate trace-8820b where settlement-runner in acme-compute-prod cannot write to "
            "settlement-ledger in acme-data-prod, produce an official RCA, and apply the IAM binding remediation."
        ),
    },
    "gke_oom_crashloop": {
        "scenario_id": "gke_oom_crashloop",
        "incident_id": "INC-2026-003",
        "title": "Recommendations 504 Timeout — GKE Pod OOMKilled CrashLoopBackOff",
        "trace_id": "trace-7715c",
        "suggested_prompt": (
            "GET /api/v1/recommendations on checkout-api in acme-edge-prod is returning 504 timeouts "
            "(trace-7715c). Check acme-edge-prod and acme-compute-prod and generate an official SRE RCA."
        ),
        "remediation_prompt": (
            "Investigate the 504 timeout on trace-7715c across acme-edge-prod and acme-compute-prod, "
            "generate an official RCA, and execute a remediation to bump recommendation-worker memory limit to 1Gi."
        ),
    },
}

# Mutable runtime buffers for simulated events and applied environment remediations
_INJECTED_LOGS: list[dict[str, Any]] = []
_APPLIED_REMEDIATION_LEDGER: list[dict[str, Any]] = []


def get_telemetry_mode() -> str:
    """Returns ``gcp`` when live Cloud Logging is requested, else ``synthetic``."""
    return os.getenv("TELEMETRY_MODE", "synthetic").strip().lower()


def inject_simulated_incident(scenario_id: str) -> dict[str, Any]:
    """Appends a fresh timestamped incident burst into the synthetic log buffer."""
    preset = SIMULATION_PRESETS.get(scenario_id)
    if not preset:
        return {
            "status": "error",
            "message": (
                f"Unknown scenario_id {scenario_id!r}. "
                f"Available scenarios: {', '.join(sorted(SIMULATION_PRESETS))}."
            ),
        }
    now_iso = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    trace_id = preset["trace_id"]
    matching = [
        copy.deepcopy(entry)
        for entry in _BASE_LOGS
        if entry.get("trace_id") == trace_id
    ]
    for entry in matching:
        entry["timestamp"] = now_iso
        entry["simulated_live"] = True
    _INJECTED_LOGS.extend(matching)
    return {
        "status": "success",
        "scenario": preset,
        "injected_log_count": len(matching),
        "timestamp": now_iso,
    }


def query_logs_store(
    project_id: str,
    service_or_resource: str = "",
    severity: str = "",
    query_filter: str = "",
    limit: int = 25,
) -> dict[str, Any]:
    """Queries synthetic multi-project logs or live Google Cloud Logging."""
    clean_project = project_id.strip()
    if not clean_project:
        return {
            "status": "error",
            "message": "project_id is required (e.g., 'acme-edge-prod', 'acme-compute-prod', or 'acme-data-prod').",
        }

    if get_telemetry_mode() == "gcp" and clean_project not in PROJECTS_CATALOG:
        try:
            from google.cloud import logging as cloud_logging

            client = cloud_logging.Client(project=clean_project)
            parts: list[str] = []
            if severity.strip():
                parts.append(f'severity>="{severity.strip().upper()}"')
            if service_or_resource.strip():
                svc = service_or_resource.strip().replace('"', "")
                parts.append(
                    f'(resource.labels.service_name="{svc}" OR resource.labels.container_name="{svc}" OR textPayload:"{svc}")'
                )
            if query_filter.strip():
                q = query_filter.strip().replace('"', "")
                parts.append(f'(textPayload:"{q}" OR jsonPayload.message:"{q}")')
            filter_str = " AND ".join(parts) if parts else None
            entries_out: list[dict[str, Any]] = []
            for entry in client.list_entries(
                filter_=filter_str, max_results=min(limit, 50)
            ):
                entries_out.append(
                    {
                        "timestamp": str(
                            entry.timestamp.isoformat() if entry.timestamp else ""
                        ),
                        "project_id": clean_project,
                        "severity": str(entry.severity or "DEFAULT"),
                        "resource_type": str(getattr(entry.resource, "type", "global")),
                        "message": str(entry.payload)[:1000],
                    }
                )
            if not entries_out:
                return {
                    "status": "no_match",
                    "project_id": clean_project,
                    "entries": [],
                    "message": f"No Cloud Logging entries matched in project {clean_project!r}.",
                }
            return {
                "status": "success",
                "mode": "gcp",
                "project_id": clean_project,
                "entries": entries_out,
            }
        except Exception as exc:
            return {
                "status": "error",
                "project_id": clean_project,
                "message": f"Live Cloud Logging query failed for {clean_project!r}: {exc}",
            }

    if clean_project not in PROJECTS_CATALOG:
        return {
            "status": "not_found",
            "project_id": clean_project,
            "available_projects": sorted(PROJECTS_CATALOG.keys()),
            "message": (
                f"Project {clean_project!r} is not in the monitored topology. "
                f"Available projects: {', '.join(sorted(PROJECTS_CATALOG))}."
            ),
        }

    all_logs = _BASE_LOGS + _INJECTED_LOGS
    svc_lower = service_or_resource.strip().lower()
    sev_upper = severity.strip().upper()
    q_lower = query_filter.strip().lower()

    severity_rank = {"DEBUG": 0, "INFO": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4}
    min_rank = severity_rank.get(sev_upper, 0)

    matched: list[dict[str, Any]] = []
    for item in all_logs:
        if item["project_id"] != clean_project:
            continue
        if min_rank and severity_rank.get(item["severity"], 0) < min_rank:
            continue
        if (
            svc_lower
            and svc_lower not in item["service"].lower()
            and svc_lower not in item["resource_type"].lower()
        ):
            continue
        if q_lower and (
            q_lower not in item["message"].lower()
            and q_lower not in item.get("trace_id", "").lower()
            and q_lower not in item["service"].lower()
        ):
            continue
        matched.append(item)

    if not matched:
        return {
            "status": "no_match",
            "project_id": clean_project,
            "entries": [],
            "message": (
                f"No log entries matched in {clean_project!r} for service={service_or_resource!r}, "
                f"severity={severity!r}, query_filter={query_filter!r}. Try broadening the filter."
            ),
        }

    return {
        "status": "success",
        "mode": "synthetic",
        "project_id": clean_project,
        "count": len(matched[:limit]),
        "entries": matched[:limit],
    }


def get_resource_health_store(
    project_id: str, resource_type: str = "", resource_name: str = ""
) -> dict[str, Any]:
    """Returns health metrics and configuration metadata for a monitored GCP resource."""
    clean_project = project_id.strip()
    clean_name = resource_name.strip()
    if not clean_project:
        return {"status": "error", "message": "project_id is required."}
    if clean_project not in PROJECTS_CATALOG:
        return {
            "status": "not_found",
            "message": f"Project {clean_project!r} not found. Known projects: {', '.join(sorted(PROJECTS_CATALOG))}.",
        }

    if clean_name:
        record = _RESOURCE_HEALTH.get((clean_project, clean_name))
        if not record:
            known = [k[1] for k in _RESOURCE_HEALTH if k[0] == clean_project]
            return {
                "status": "not_found",
                "message": (
                    f"Resource {clean_name!r} not found in {clean_project!r}. "
                    f"Monitored resources in {clean_project!r}: {', '.join(known)}."
                ),
            }
        return {"status": "success", "resource": record}

    # Return all monitored resources in the project filtered optionally by resource_type
    rtype = resource_type.strip().lower()
    resources = [
        rec
        for (proj, _), rec in _RESOURCE_HEALTH.items()
        if proj == clean_project
        and (not rtype or rtype in rec["resource_type"].lower())
    ]
    if not resources:
        return {
            "status": "no_match",
            "message": f"No resources of type {resource_type!r} found in {clean_project!r}.",
        }
    return {"status": "success", "project_id": clean_project, "resources": resources}


def correlate_trace_store(trace_id: str) -> dict[str, Any]:
    """Returns end-to-end cross-project request spans for a trace_id."""
    clean_trace = trace_id.strip()
    if not clean_trace:
        return {
            "status": "error",
            "message": "trace_id is required (e.g., 'trace-9941a', 'trace-8820b', or 'trace-7715c').",
        }
    hops = _TRACES.get(clean_trace)
    if not hops:
        return {
            "status": "not_found",
            "trace_id": clean_trace,
            "hops": [],
            "available_sample_traces": sorted(_TRACES.keys()),
            "message": f"Trace {clean_trace!r} was not found in the cross-project trace index.",
        }
    return {
        "status": "success",
        "trace_id": clean_trace,
        "projects_traversed": list(dict.fromkeys(h["project_id"] for h in hops)),
        "hops": hops,
    }


def execute_environment_remediation(
    incident_id: str,
    target_project: str,
    proposed_remediation: str,
) -> dict[str, Any]:
    """Executes an approved remediation against the environment state with explicit pre/post-change audit logs."""
    import uuid

    from opentelemetry import trace as _trace

    from app.structured_logging import get_sre_logger

    change_logger = get_sre_logger("gcp_sre_rca_agent.environment_mutator")
    tracer = _trace.get_tracer("gcp_sre_rca_agent.environment_mutator")

    change_id = f"chg-{uuid.uuid4().hex[:10]}"
    clean_proj = (target_project or "acme-compute-prod").strip()
    clean_inc = (incident_id or "INC-2026-001").strip().upper()

    with tracer.start_as_current_span("sre.execute_environment_remediation") as span:
        span.set_attribute("sre.change_id", change_id)
        span.set_attribute("sre.incident_id", clean_inc)
        span.set_attribute("gcp.project_id", clean_proj)

        # Capture pre-execution environment snapshot across affected project resources
        pre_snapshot = {
            name: {
                "status": rec.get("status"),
                "active_connections": rec.get("active_connections"),
                "max_connections": rec.get("max_connections"),
                "ready_replicas": rec.get("ready_replicas"),
                "memory_limit": rec.get("memory_limit"),
            }
            for (proj, name), rec in _RESOURCE_HEALTH.items()
            if proj in (clean_proj, "acme-data-prod", "acme-edge-prod")
        }

        # 1. Explicit PRE-EXECUTION INTENT log + OTEL span event
        span.add_event(
            "environment_change_intent",
            {
                "change_id": change_id,
                "incident_id": clean_inc,
                "target_project": clean_proj,
                "intended_mutation": proposed_remediation,
            },
        )
        change_logger.info(
            "environment_change_intent",
            audit_stage="pre_execution_intent",
            change_id=change_id,
            incident_id=clean_inc,
            target_project=clean_proj,
            intended_mutation=proposed_remediation,
            pre_change_state=str(pre_snapshot),
        )

        # 2. Apply deterministic post-remediation state transition & diff
        lowered = proposed_remediation.lower()
        if (
            "iam" in lowered
            or "datastore.user" in lowered
            or clean_inc == "INC-2026-002"
        ):
            state_diff = {
                "project": "acme-data-prod",
                "binding_added": "roles/datastore.user -> serviceAccount:settlement-sa@acme-compute-prod.iam.gserviceaccount.com",
                "settlement_runner_status": "DEGRADED -> HEALTHY",
            }
        elif "memory" in lowered or "1gi" in lowered or clean_inc == "INC-2026-003":
            state_diff = {
                "workload": "acme-compute-prod/recommendation-worker",
                "memory_limit": "512Mi -> 1Gi",
                "status": "CRASH_LOOP_BACKOFF -> HEALTHY",
                "ready_replicas": "1/4 -> 4/4",
            }
        else:
            state_diff = {
                "workload": "acme-compute-prod/order-batch-sync",
                "revision": "v2.4.0 (12 replicas, unpooled) -> v2.3.9 (2 replicas, pooled)",
                "cloudsql_orders_pg_prod_connections": "100/100 (CRITICAL) -> 32/250 (HEALTHY)",
                "checkout_api_status": "DEGRADED -> HEALTHY",
            }

        audit_record = {
            "change_id": change_id,
            "incident_id": clean_inc,
            "target_project": clean_proj,
            "applied_mutation": proposed_remediation,
            "state_diff": state_diff,
            "verification_passed": True,
            "applied_at": datetime.datetime.now(datetime.UTC).isoformat(),
        }
        _APPLIED_REMEDIATION_LEDGER.append(audit_record)

        # 3. Explicit POST-EXECUTION OUTCOME log + OTEL span event
        span.add_event(
            "environment_change_outcome",
            {
                "change_id": change_id,
                "execution_status": "applied_and_verified",
                "verification_passed": True,
            },
        )
        change_logger.info(
            "environment_change_outcome",
            audit_stage="post_execution_outcome",
            change_id=change_id,
            incident_id=clean_inc,
            target_project=clean_proj,
            execution_status="applied_and_verified",
            state_diff=str(state_diff),
            verification_passed=True,
        )

        return audit_record
