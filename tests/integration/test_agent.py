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

"""Integration tests for gcp-sre-rca-agent parallel RCA workflow and RequestInput HITL pause/resume."""

from __future__ import annotations

import pytest
from google.adk.agents.run_config import RunConfig, StreamingMode
from google.adk.artifacts import InMemoryArtifactService
from google.adk.memory import InMemoryMemoryService
from google.adk.runners import Runner
from google.adk.sessions import InMemorySessionService
from google.genai import types

from app.agent import app


def test_agent_stream_onboarding() -> None:
    """Tests that onboarding/capability queries stream clean text responses."""
    session_service = InMemorySessionService()
    artifact_service = InMemoryArtifactService()
    memory_service = InMemoryMemoryService()

    session = session_service.create_session_sync(user_id="test_user", app_name="app")
    runner = Runner(
        app=app,
        session_service=session_service,
        artifact_service=artifact_service,
        memory_service=memory_service,
    )

    message = types.Content(
        role="user",
        parts=[
            types.Part.from_text(
                text="What GCP projects and SRE capabilities do you support?"
            )
        ],
    )

    events = list(
        runner.run(
            new_message=message,
            user_id="test_user",
            session_id=session.id,
            run_config=RunConfig(streaming_mode=StreamingMode.SSE),
        )
    )
    assert len(events) > 0
    assert any(
        event.content
        and event.content.parts
        and any(p.text for p in event.content.parts)
        for event in events
    )


@pytest.mark.asyncio
async def test_parallel_rca_and_hitl_remediation_pause_resume() -> None:
    """Drives parallel Compute + Data/IAM investigation -> RequestInput HITL pause -> SRE approval resume."""
    session_service = InMemorySessionService()
    artifact_service = InMemoryArtifactService()
    memory_service = InMemoryMemoryService()

    session = await session_service.create_session(user_id="sre_lead", app_name="app")
    runner = Runner(
        app=app,
        session_service=session_service,
        artifact_service=artifact_service,
        memory_service=memory_service,
    )

    msg = types.Content(
        role="user",
        parts=[
            types.Part.from_text(
                text=(
                    "Investigate the HTTP 503 checkout outage on trace-9941a across acme-edge-prod, "
                    "acme-compute-prod, and acme-data-prod, generate an official RCA, and execute a live "
                    "remediation to roll back order-batch-sync."
                )
            )
        ],
    )

    interrupt_call_id: str | None = None
    pre_pause_texts: list[str] = []

    async for event in runner.run_async(
        user_id="sre_lead",
        session_id=session.id,
        new_message=msg,
    ):
        if event.content and event.content.parts:
            for part in event.content.parts:
                if part.text:
                    pre_pause_texts.append(part.text)
                if (
                    part.function_call
                    and part.function_call.name == "adk_request_input"
                ):
                    interrupt_call_id = part.function_call.id

    assert interrupt_call_id is not None, (
        "Expected RequestInput HITL pause for live remediation"
    )
    assert any("Official SRE Root Cause Analysis" in t for t in pre_pause_texts)

    resume_msg = types.Content(
        role="user",
        parts=[
            types.Part(
                function_response=types.FunctionResponse(
                    id=interrupt_call_id,
                    name="adk_request_input",
                    response={"approved": True, "decision": "approve"},
                )
            )
        ],
    )

    post_resume_texts: list[str] = []
    async for event in runner.run_async(
        user_id="sre_lead",
        session_id=session.id,
        new_message=resume_msg,
    ):
        if event.content and event.content.parts:
            for part in event.content.parts:
                if part.text:
                    post_resume_texts.append(part.text)

    assert any("APPROVED & EXECUTED" in t for t in post_resume_texts)
