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

"""CloudPulse SRE Incident Console — FastAPI dashboard for gcp-sre-rca-agent.

Supports two execution backends seamlessly:
1. Remote Agent Runtime Mode (when ``AGENT_RUNTIME_ID`` is set): Queries
   ``VertexAiSessionService`` and streams via ``vertexai.agent_engines`` so
   incidents started in Gemini Enterprise, GCP Playground, or this console share
   one unified session & HITL approval queue.
2. Local Embedded Mode (when ``AGENT_RUNTIME_ID`` is unset): Runs ``app.agent.app``
   directly in-process with ``InMemorySessionService`` so developers and automated
   evaluators can run the full console locally out of the box.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import HTMLResponse
from google.genai import types
from pydantic import BaseModel

BASE_DIR = Path(__file__).resolve().parent
ROOT_DIR = BASE_DIR.parent
INDEX_HTML_PATH = BASE_DIR / "static" / "index.html"
EXAMPLES_DIR = ROOT_DIR / "examples" / "architectures"
DEFAULT_USER_ID = "default-user"

load_dotenv(ROOT_DIR / ".env")


class ChatRequest(BaseModel):
    """Incident investigation or architecture context message."""

    message: str
    session_id: str | None = None
    architecture_title: str | None = None
    architecture_content: str | None = None


class ActionRequest(BaseModel):
    """SRE Lead approval or rejection payload for paused RequestInput sessions."""

    interrupt_id: str
    approved: bool
    note: str = ""


app = FastAPI(
    title="CloudPulse SRE Incident Console",
    description="Cross-Project GCP Troubleshooting, Architecture Context, HITL Remediation & Official RCA Console",
)

# Lazily initialized in-process runner for Local Embedded Mode
_local_state: dict[str, Any] = {}


def _is_remote_mode() -> bool:
    return bool((os.getenv("AGENT_RUNTIME_ID") or "").strip())


def _parse_remote_runtime() -> tuple[str, str, str, str]:
    runtime_id = (os.getenv("AGENT_RUNTIME_ID") or "").strip()
    parts = runtime_id.split("/")
    if len(parts) == 6 and parts[0] == "projects" and parts[2] == "locations":
        proj_from_uri, location, engine_id = parts[1], parts[3], parts[5]
        full_resource = runtime_id
    else:
        proj_from_uri = ""
        location = os.getenv("GOOGLE_CLOUD_REGION", "us-central1")
        engine_id = runtime_id
        proj_env = os.getenv("GOOGLE_CLOUD_PROJECT") or ""
        full_resource = (
            f"projects/{proj_env}/locations/{location}/reasoningEngines/{engine_id}"
        )

    project_id = os.getenv("GOOGLE_CLOUD_PROJECT") or proj_from_uri
    if not project_id:
        raise RuntimeError(
            "GOOGLE_CLOUD_PROJECT is required when AGENT_RUNTIME_ID is set."
        )
    return project_id, location, engine_id, full_resource


def _get_session_service():
    if _is_remote_mode():
        from google.adk.sessions.vertex_ai_session_service import VertexAiSessionService

        project_id, location, engine_id, _ = _parse_remote_runtime()
        return VertexAiSessionService(
            project=project_id,
            location=location,
            agent_engine_id=engine_id,
        )

    if "session_service" not in _local_state:
        from google.adk.artifacts import InMemoryArtifactService
        from google.adk.memory import InMemoryMemoryService
        from google.adk.runners import Runner
        from google.adk.sessions import InMemorySessionService

        from app.agent import app as adk_app

        sess_svc = InMemorySessionService()
        art_svc = InMemoryArtifactService()
        mem_svc = InMemoryMemoryService()
        runner = Runner(
            app=adk_app,
            session_service=sess_svc,
            artifact_service=art_svc,
            memory_service=mem_svc,
            auto_create_session=True,
        )
        _local_state["session_service"] = sess_svc
        _local_state["runner"] = runner
    return _local_state["session_service"]


async def _extract_session_details(svc: Any, session_summary: Any) -> dict[str, Any]:
    user_id = getattr(session_summary, "user_id", None) or DEFAULT_USER_ID
    full = await svc.get_session(
        app_name="app",
        user_id=user_id,
        session_id=session_summary.id,
    )
    if not full:
        return {"unresolved": [], "rcas": []}

    requested: dict[str, dict[str, Any]] = {}
    resolved: set[str] = set()
    latest_text = ""

    for ev in full.events or []:
        if not ev.content or not ev.content.parts:
            continue
        for part in ev.content.parts:
            if part.text:
                latest_text = part.text.strip()
            if part.function_call and part.function_call.name == "adk_request_input":
                cid = part.function_call.id or ""
                args = dict(part.function_call.args or {})
                iid = str(args.get("interruptId") or cid)
                requested[iid] = {
                    "call_id": cid or iid,
                    "session_id": full.id,
                    "user_id": user_id,
                    "interrupt_id": cid or iid,
                    "payload": args.get("payload") or {},
                    "message": args.get("message") or "",
                    "rca_preview": latest_text,
                }
            if (
                part.function_response
                and part.function_response.name == "adk_request_input"
            ):
                if part.function_response.id:
                    resolved.add(part.function_response.id)

    unresolved = [
        info
        for iid, info in requested.items()
        if iid not in resolved and info["call_id"] not in resolved
    ]

    state = getattr(full, "state", None) or {}
    rcas: list[dict[str, Any]] = []
    if state.get("user:latest_rca_markdown"):
        rcas.append(
            {
                "session_id": full.id,
                "incident_id": state.get("user:latest_incident_id", "INC-2026-001"),
                "markdown": state["user:latest_rca_markdown"],
            }
        )
    return {"unresolved": unresolved, "rcas": rcas}


@app.get("/", response_class=HTMLResponse)
async def serve_console() -> HTMLResponse:
    """Serves the interactive glassmorphism CloudPulse SRE Incident Console."""
    return HTMLResponse(content=INDEX_HTML_PATH.read_text(encoding="utf-8"))


@app.get("/api/presets")
async def get_presets() -> dict[str, Any]:
    """Returns built-in 1-click multi-project incident presets and sample architecture docs."""
    presets: dict[str, Any] = {}
    try:
        from app.telemetry_store import SIMULATION_PRESETS

        presets = SIMULATION_PRESETS
    except ImportError:
        presets = {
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

    sample_architectures: list[dict[str, str]] = []
    if EXAMPLES_DIR.exists():
        for md_file in sorted(EXAMPLES_DIR.glob("*.md")):
            sample_architectures.append(
                {
                    "filename": md_file.name,
                    "title": md_file.stem.replace("_", " ").title(),
                    "content": md_file.read_text(encoding="utf-8"),
                }
            )
    else:
        sample_architectures = [
            {
                "filename": "acme_commerce_multi_project.md",
                "title": "Acme Commerce Multi Project",
                "content": (
                    "# Acme Commerce — Multi-Project GCP Production Architecture\n\n"
                    "- `acme-edge-prod`: Cloud Run `checkout-api` (SLO 99.95%)\n"
                    "- `acme-compute-prod`: GKE `order-worker`, `order-batch-sync`, `recommendation-worker`; GCE `settlement-runner`\n"
                    "- `acme-data-prod`: Cloud SQL PG16 `orders-pg-prod` (`max_connections=100`), Firestore `settlement-ledger`\n"
                ),
            },
            {
                "filename": "payments_ledger_hub_spoke.md",
                "title": "Payments Ledger Hub Spoke",
                "content": (
                    "# Payments Settlement Pipeline — Cross-Project IAM\n\n"
                    "- Compute SA `settlement-sa@acme-compute-prod.iam.gserviceaccount.com` requires `roles/datastore.user` on `acme-data-prod`.\n"
                ),
            },
        ]

    return {
        "mode": "agent_runtime" if _is_remote_mode() else "local_embedded",
        "presets": list(presets.values()),
        "sample_architectures": sample_architectures,
    }


@app.post("/api/chat")
async def run_investigation(body: ChatRequest) -> dict[str, Any]:
    """Sends an investigation prompt or architecture upload to gcp-sre-rca-agent."""
    prompt_parts: list[str] = []
    if body.architecture_content and body.architecture_content.strip():
        title = (body.architecture_title or "Uploaded System Architecture").strip()
        prompt_parts.append(
            f"Save our system architecture titled '{title}':\n\n{body.architecture_content.strip()}"
        )
    if body.message and body.message.strip():
        prompt_parts.append(body.message.strip())

    combined_prompt = "\n\n".join(prompt_parts).strip()
    if not combined_prompt:
        raise HTTPException(
            status_code=400, detail="Message or architecture_content is required."
        )

    try:
        if _is_remote_mode():
            import vertexai
            from vertexai import agent_engines

            project_id, location, _, full_resource = _parse_remote_runtime()
            vertexai.init(project=project_id, location=location)
            remote_agent = agent_engines.get(full_resource)

            session_id = body.session_id
            if not session_id:
                created = await remote_agent.async_create_session(
                    user_id=DEFAULT_USER_ID
                )
                session_id = created["id"]

            texts: list[str] = []
            paused = False
            async for event in remote_agent.async_stream_query(
                user_id=DEFAULT_USER_ID,
                session_id=session_id,
                message=combined_prompt,
            ):
                if isinstance(event, dict):
                    for part in (event.get("content") or {}).get("parts") or []:
                        if isinstance(part, dict) and part.get("text"):
                            texts.append(str(part["text"]).strip())
                        if (
                            isinstance(part, dict)
                            and (part.get("function_call") or {}).get("name")
                            == "adk_request_input"
                        ):
                            paused = True

            reply_md = "\n\n".join(dict.fromkeys(t for t in texts if t))
            return {
                "session_id": session_id,
                "reply": reply_md,
                "paused_for_approval": paused,
            }

        # Local Embedded Mode
        svc = _get_session_service()
        runner = _local_state["runner"]
        session_id = body.session_id
        if not session_id:
            created_sess = await svc.create_session(
                app_name="app", user_id=DEFAULT_USER_ID
            )
            session_id = created_sess.id

        texts = []
        paused = False
        msg = types.Content(
            role="user", parts=[types.Part.from_text(text=combined_prompt)]
        )
        async for event in runner.run_async(
            user_id=DEFAULT_USER_ID,
            session_id=session_id,
            new_message=msg,
        ):
            if event.content and event.content.parts:
                for part in event.content.parts:
                    if part.text:
                        texts.append(part.text.strip())
                    if (
                        part.function_call
                        and part.function_call.name == "adk_request_input"
                    ):
                        paused = True

        full_sess = await svc.get_session(
            app_name="app", user_id=DEFAULT_USER_ID, session_id=session_id
        )
        rca_md = (
            (full_sess.state or {}).get("user:latest_rca_markdown", "")
            if full_sess
            else ""
        )
        reply_md = "\n\n".join(dict.fromkeys(t for t in texts if t))
        return {
            "session_id": session_id,
            "reply": reply_md,
            "rca_markdown": rca_md,
            "paused_for_approval": paused,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.get("/api/pending")
async def list_pending_and_rcas() -> dict[str, Any]:
    """Lists unresolved RequestInput remediation approvals and generated Official RCAs."""
    try:
        svc = _get_session_service()
        listed = await svc.list_sessions(app_name="app", user_id=None)
        sessions = listed.sessions or []
        results = await asyncio.gather(
            *[_extract_session_details(svc, s) for s in sessions]
        )
        pending = [item for r in results for item in r["unresolved"]]
        rcas = [item for r in results for item in r["rcas"]]
        return {"count": len(pending), "pending": pending, "rcas": rcas}
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc


@app.post("/api/action/{session_id}")
async def resolve_remediation(session_id: str, body: ActionRequest) -> dict[str, Any]:
    """Resumes a paused RequestInput remediation session with SRE Lead approval/rejection."""
    try:
        svc = _get_session_service()
        listed = await svc.list_sessions(app_name="app", user_id=None)
        matched_owner = next(
            (
                s.user_id
                for s in (listed.sessions or [])
                if s.id == session_id and s.user_id
            ),
            None,
        )
        session_user_id = (
            DEFAULT_USER_ID
            if matched_owner in (None, DEFAULT_USER_ID)
            else matched_owner
        )

        resume_dict: dict[str, Any] = {
            "role": "user",
            "parts": [
                {
                    "function_response": {
                        "id": body.interrupt_id,
                        "name": "adk_request_input",
                        "response": {
                            "approved": body.approved,
                            "decision": "approve" if body.approved else "reject",
                            "note": body.note,
                        },
                    }
                }
            ],
        }

        texts: list[str] = []
        if _is_remote_mode():
            import vertexai
            from vertexai import agent_engines

            project_id, location, _, full_resource = _parse_remote_runtime()
            vertexai.init(project=project_id, location=location)
            remote_agent = agent_engines.get(full_resource)
            async for event in remote_agent.async_stream_query(
                user_id=session_user_id,
                session_id=session_id,
                message=resume_dict,
            ):
                if isinstance(event, dict):
                    for part in (event.get("content") or {}).get("parts") or []:
                        if isinstance(part, dict) and part.get("text"):
                            texts.append(str(part["text"]).strip())
        else:
            runner = _local_state["runner"]
            content_obj = types.Content.model_validate(resume_dict)
            async for event in runner.run_async(
                user_id=session_user_id,
                session_id=session_id,
                new_message=content_obj,
            ):
                if event.content and event.content.parts:
                    for part in event.content.parts:
                        if part.text:
                            texts.append(part.text.strip())

        final_text = "\n\n".join(dict.fromkeys(t for t in texts if t)) or (
            f"Remediation {'approved' if body.approved else 'rejected'}."
        )
        return {
            "status": "approved" if body.approved else "rejected",
            "approved": body.approved,
            "session_id": session_id,
            "final_review": final_text,
        }
    except Exception as exc:
        raise HTTPException(status_code=500, detail=str(exc)) from exc
