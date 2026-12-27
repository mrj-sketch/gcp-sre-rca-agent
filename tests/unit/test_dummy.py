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

"""Deterministic unit tests for tools, SKILL.md runbooks, safety guardrails, routing, and SRE Console."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from google.adk.skills import load_skill_from_dir
from google.adk.tools.skill_toolset import SkillToolset

from app.agent import (
    FAST_TIER_MODEL,
    REASONING_TIER_MODEL,
    SKILLS_DIR,
    WORKHORSE_TIER_MODEL,
    _assess_incident_complexity,
    _classify_request,
    app,
    compute_investigator,
    data_iam_investigator,
    deep_rca_synthesizer,
    onboarding_agent,
    render_official_rca_markdown,
    root_agent,
    standard_rca_synthesizer,
)
from app.safety_plugin import (
    SreSafetyPlugin,
    is_destructive_request,
    scrub_sensitive_text,
)
from app.structured_logging import get_sre_logger
from app.telemetry_store import execute_environment_remediation
from app.tools import (
    correlate_cross_project_trace,
    ingest_architecture_doc,
    inspect_resource_health,
    list_monitored_projects,
    query_project_logs,
    save_official_rca_artifact,
    trigger_incident_simulation,
)
from sre_console.main import app as console_app


class _StubToolContext:
    """Minimal ToolContext test double supporting state and async save_artifact."""

    def __init__(self) -> None:
        self.state: dict = {}
        self.saved_artifacts: dict = {}

    async def save_artifact(self, filename: str, artifact: object) -> int:
        self.saved_artifacts[filename] = artifact
        return 1


def test_app_and_root_agent_wiring() -> None:
    """Verifies root_agent, resumability, compaction, and safety plugin registration."""
    assert root_agent.name == "gcp_sre_rca_agent"
    assert app.name == "app"
    assert app.resumability_config is not None
    assert app.resumability_config.is_resumable is True
    assert app.events_compaction_config is not None
    assert any(p.name == "sre_safety_plugin" for p in (app.plugins or []))


def test_strategic_model_tier_routing() -> None:
    """Verifies 3-tier model allocation (flash-lite, flash, pro) and dynamic complexity routing."""
    assert len({FAST_TIER_MODEL, WORKHORSE_TIER_MODEL, REASONING_TIER_MODEL}) == 3

    def _model_id(agent_obj: object) -> str:
        m = getattr(agent_obj, "model", "")
        return str(getattr(m, "model", m))

    assert _model_id(onboarding_agent) == FAST_TIER_MODEL
    assert _model_id(compute_investigator) == WORKHORSE_TIER_MODEL
    assert _model_id(data_iam_investigator) == WORKHORSE_TIER_MODEL
    assert _model_id(standard_rca_synthesizer) == WORKHORSE_TIER_MODEL
    assert _model_id(deep_rca_synthesizer) == REASONING_TIER_MODEL

    # Complex multi-project / critical cascade routes to Pro reasoning tier
    pro_route, pro_model, _ = _assess_incident_complexity(
        {
            "compute_investigator": {
                "projects_inspected": ["acme-edge-prod", "acme-compute-prod"]
            },
            "data_iam_investigator": {"projects_inspected": ["acme-data-prod"]},
        },
        "HTTP 503 checkout outage on trace-9941a",
    )
    assert pro_route == "DEEP_PRO_TIER"
    assert pro_model == REASONING_TIER_MODEL

    # Localized single-project warning routes to cost-efficient Flash tier
    std_route, std_model, _ = _assess_incident_complexity(
        {
            "compute_investigator": {"projects_inspected": ["acme-compute-prod"]},
            "data_iam_investigator": {"projects_inspected": []},
        },
        "Minor elevated latency warning on dev worker",
    )
    assert std_route == "STANDARD_FLASH_TIER"
    assert std_model == WORKHORSE_TIER_MODEL


def test_runtime_skills_load_cleanly() -> None:
    """Verifies all four SKILL.md runbooks pass ADK Frontmatter validation and build a SkillToolset."""
    skill_dirs = [
        "gke-troubleshooting",
        "cloud-run-troubleshooting",
        "cloud-sql-troubleshooting",
        "gce-iam-networking",
    ]
    loaded = []
    for name in skill_dirs:
        path = Path(SKILLS_DIR) / name
        assert (path / "SKILL.md").exists(), f"Missing SKILL.md in {path}"
        skill = load_skill_from_dir(path)
        assert skill.name == name
        loaded.append(skill)

    toolset = SkillToolset(skills=loaded)
    assert toolset is not None


def test_query_project_logs_success_and_failures() -> None:
    """Tests cross-project log tool happy paths and structured error/empty returns."""
    missing = query_project_logs(project_id="")
    assert missing["status"] == "error"

    unknown = query_project_logs(project_id="nonexistent-project")
    assert unknown["status"] == "not_found"

    no_hit = query_project_logs(
        project_id="acme-edge-prod", query_filter="zzz_unlikely_token_zzz"
    )
    assert no_hit["status"] == "no_match"

    ctx = SimpleNamespace(state={})
    hit = query_project_logs(
        project_id="acme-data-prod",
        severity="ERROR",
        query_filter="trace-9941a",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert hit["status"] == "success"
    assert hit["count"] >= 1
    assert "acme-data-prod" in ctx.state["temp:queried_projects"]


def test_resource_health_and_trace_correlation() -> None:
    """Tests resource golden signals and multi-project distributed trace correlation."""
    bad_trace = correlate_cross_project_trace(trace_id="")
    assert bad_trace["status"] == "error"

    missing_trace = correlate_cross_project_trace(trace_id="trace-00000")
    assert missing_trace["status"] == "not_found"

    trace_ok = correlate_cross_project_trace(trace_id="trace-9941a")
    assert trace_ok["status"] == "success"
    assert trace_ok["projects_traversed"] == [
        "acme-edge-prod",
        "acme-compute-prod",
        "acme-data-prod",
    ]

    db_health = inspect_resource_health(
        project_id="acme-data-prod",
        resource_name="orders-pg-prod",
    )
    assert db_health["status"] == "success"
    assert db_health["resource"]["active_connections"] == 100

    missing_res = inspect_resource_health(
        project_id="acme-data-prod",
        resource_name="unknown-db",
    )
    assert missing_res["status"] == "not_found"


@pytest.mark.asyncio
async def test_architecture_ingestion_and_rca_artifact_tools() -> None:
    """Tests persistent user: state + artifact saving with automatic credential scrubbing."""
    ctx = _StubToolContext()

    empty_res = await ingest_architecture_doc(
        title="Empty", architecture_content="   ", tool_context=ctx
    )  # type: ignore[arg-type]
    assert empty_res["status"] == "error"

    ingested = await ingest_architecture_doc(
        title="Payments Hub",
        architecture_content="Cloud Run -> GKE with token Bearer secret_abc123_xyz",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert ingested["status"] == "success"
    assert ingested["secrets_redacted"] is True
    assert "[REDACTED_TOKEN]" in ctx.state["user:system_architecture"]
    assert "user:system_architecture.md" in ctx.saved_artifacts

    projects_info = list_monitored_projects(tool_context=ctx)  # type: ignore[arg-type]
    assert projects_info["status"] == "success"
    assert len(projects_info["projects"]) == 3

    rca_saved = await save_official_rca_artifact(
        incident_id="inc-2026-001",
        rca_markdown="# Official RCA\nRoot cause verified.",
        severity="SEV-1",
        summary="Cloud SQL max_connections saturated.",
        tool_context=ctx,  # type: ignore[arg-type]
    )
    assert rca_saved["status"] == "success"
    assert rca_saved["artifact_filename"] == "user:RCA-INC-2026-001.md"
    assert len(ctx.state["user:recent_rcas"]) == 1


def test_incident_simulator_and_safety_helpers() -> None:
    """Tests 1-click incident simulation, secret scrubbing, destructive guardrail, and router."""
    bad_sim = trigger_incident_simulation("unknown_preset")
    assert bad_sim["status"] == "error"

    ok_sim = trigger_incident_simulation("db_pool_exhaustion")
    assert ok_sim["status"] == "success"
    assert ok_sim["injected_log_count"] >= 3

    fake_api_key = "AIza" + ("X" * 35)
    scrubbed, changed = scrub_sensitive_text(
        f"Authorization: Bearer super_secret_jwt and key {fake_api_key}"
    )
    assert changed is True
    assert "super_secret_jwt" not in scrubbed
    assert fake_api_key not in scrubbed

    assert (
        is_destructive_request("Please run gcloud projects delete acme-data-prod")
        is True
    )
    assert _classify_request("gcloud projects delete acme-data-prod") == (
        "BLOCKED",
        False,
    )
    assert _classify_request("Hello, what can you do?") == ("ONBOARDING", False)
    assert _classify_request("Investigate HTTP 503 on trace-9941a") == (
        "INVESTIGATE",
        False,
    )
    assert _classify_request(
        "Investigate HTTP 503 on trace-9941a and execute a live remediation"
    ) == ("INVESTIGATE", True)

    md = render_official_rca_markdown(
        {
            "incident_id": "INC-2026-001",
            "title": "DB Pool Exhaustion",
            "severity": "SEV-1",
            "executive_summary": "Checkout 503 outage.",
            "affected_projects_and_services": ["acme-edge-prod/checkout-api"],
            "utc_timeline": ["14:01Z DB saturated"],
            "root_cause": "Unpooled batch replicas.",
            "five_whys": ["Why 1", "Why 2"],
            "proposed_remediation": "Rollback order-batch-sync",
            "remediation_target_project": "acme-compute-prod",
            "blast_radius": "Low",
            "action_items": [
                {
                    "category": "Prevent",
                    "priority": "P0",
                    "owner_team": "DBA",
                    "action": "Enable PgBouncer",
                }
            ],
        }
    )
    assert "Official SRE Root Cause Analysis — INC-2026-001" in md
    assert "[Prevent | P0]" in md


@pytest.mark.asyncio
async def test_sre_console_fastapi_endpoints() -> None:
    """Verifies the standalone SRE Incident Console UI serves HTML, presets, and queue JSON."""
    transport = httpx.ASGITransport(app=console_app)
    async with httpx.AsyncClient(
        transport=transport, base_url="http://testserver"
    ) as client:
        home = await client.get("/")
        assert home.status_code == 200
        assert "CloudPulse SRE" in home.text

        presets = await client.get("/api/presets")
        assert presets.status_code == 200
        payload = presets.json()
        assert len(payload["presets"]) == 3
        assert len(payload["sample_architectures"]) >= 2

        pending = await client.get("/api/pending")
        assert pending.status_code == 200
        assert "pending" in pending.json()


def test_structured_logging_otel_and_redaction(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies structlog JSON processor pipeline injects GCP severity, OTEL trace IDs, and redacts secrets."""
    import json as _json

    from opentelemetry import trace as _trace

    tracer = _trace.get_tracer("test_structlog")
    log = get_sre_logger("unit_test_component")
    with tracer.start_as_current_span("test_span"):
        log.info(
            "remediation_audit_check",
            incident_id="INC-2026-001",
            auth_header="Bearer secret_token_value_123",
        )

    captured = capsys.readouterr().out.strip().splitlines()[-1]
    parsed = _json.loads(captured)
    assert parsed["event"] == "remediation_audit_check"
    assert parsed["severity"] == "INFO"
    assert parsed["component"] == "unit_test_component"
    assert "timestamp" in parsed
    assert "REDACTED_TOKEN" in parsed["auth_header"]
    assert "secret_token_value_123" not in parsed["auth_header"]


@pytest.mark.asyncio
async def test_pre_execution_intent_and_post_execution_outcome_audit(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verifies explicit pre-execution intent and post-execution outcome logs for tools & environment changes."""
    import json as _json

    plugin = SreSafetyPlugin()
    tool_stub = SimpleNamespace(name="trigger_incident_simulation")
    args = {"scenario_id": "db_pool_exhaustion"}
    ctx_stub = SimpleNamespace(agent_name="onboarding_agent")

    await plugin.before_tool_callback(
        tool=tool_stub, tool_args=args, tool_context=ctx_stub
    )
    await plugin.after_tool_callback(
        tool=tool_stub,
        tool_args=args,
        tool_context=ctx_stub,
        result={"status": "success"},
    )

    audit = execute_environment_remediation(
        incident_id="INC-2026-001",
        target_project="acme-compute-prod",
        proposed_remediation="Rollback order-batch-sync to v2.3.9 and raise max_connections to 250",
    )
    assert audit["verification_passed"] is True

    lines = [
        _json.loads(line)
        for line in capsys.readouterr().out.strip().splitlines()
        if line.strip().startswith("{")
    ]
    events = {entry["event"]: entry for entry in lines}
    assert "tool_execution_intent" in events
    assert events["tool_execution_intent"]["audit_stage"] == "pre_execution_intent"
    assert "tool_execution_outcome" in events
    assert events["tool_execution_outcome"]["audit_stage"] == "post_execution_outcome"
    assert (
        events["tool_execution_intent"]["action_correlation_id"]
        == events["tool_execution_outcome"]["action_correlation_id"]
    )
    assert "environment_change_intent" in events
    assert "pre_change_state" in events["environment_change_intent"]
    assert "environment_change_outcome" in events
    assert (
        events["environment_change_outcome"]["execution_status"]
        == "applied_and_verified"
    )
    assert (
        events["environment_change_intent"]["change_id"]
        == events["environment_change_outcome"]["change_id"]
    )
