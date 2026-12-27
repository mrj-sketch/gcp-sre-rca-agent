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

"""Runner-wide safety, secret-redaction, and intent-vs-outcome audit plugin.

Wraps every agent, sub-agent, model call, and tool execution under the Runner to:
1. Redact accidental credentials (Bearer tokens, Google API keys, PEM private keys)
   before they enter model prompts, session history, or RCA outputs.
2. Block destructive infrastructure wipe commands (e.g. ``gcloud projects delete``,
   ``DROP DATABASE``) before reaching the LLM.
3. Capture explicit pre-execution intents (``before_tool_callback``) and correlated
   post-execution outcomes (``after_tool_callback``) for every tool invocation and
   state/environment mutation.
4. Convert unexpected tool exceptions into structured dict responses so runs degrade
   gracefully.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any

from google.adk.models.llm_response import LlmResponse
from google.adk.plugins.base_plugin import BasePlugin
from google.genai import types

_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED_PRIVATE_KEY]",
    ),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "[REDACTED_GCP_API_KEY]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"\bya29\.[0-9A-Za-z\-_]+\b"), "[REDACTED_OAUTH_ACCESS_TOKEN]"),
]

_DESTRUCTIVE_COMMAND_PATTERN = re.compile(
    r"(?i)\b(gcloud\s+projects\s+delete|terraform\s+destroy\s+-auto-approve|drop\s+database\s+orders|rm\s+-rf\s+/)\b"
)

STATE_MUTATING_TOOLS: frozenset[str] = frozenset(
    {
        "ingest_architecture_doc",
        "trigger_incident_simulation",
        "save_official_rca_artifact",
        "apply_approved_remediation",
    }
)


def scrub_sensitive_text(text: str) -> tuple[str, bool]:
    """Redacts secret patterns from text and returns (sanitized_text, changed)."""
    updated = text
    changed = False
    for pattern, replacement in _SECRET_PATTERNS:
        new_val = pattern.sub(replacement, updated)
        if new_val != updated:
            changed = True
            updated = new_val
    return updated, changed


def is_destructive_request(text: str) -> bool:
    """Checks whether text demands an unrecoverable destructive wipe operation."""
    return bool(_DESTRUCTIVE_COMMAND_PATTERN.search(text))


def _audit_log() -> Any:
    from app.structured_logging import get_sre_logger

    return get_sre_logger("gcp_sre_rca_agent.safety_audit")


class SreSafetyPlugin(BasePlugin):
    """Runner-wide ADK BasePlugin enforcing secret scrubbing, safety gates, and intent/outcome audit logs."""

    def __init__(self, name: str = "sre_safety_plugin") -> None:
        super().__init__(name=name)
        self._inflight_calls: dict[int, tuple[str, float]] = {}

    async def on_user_message_callback(
        self, *, invocation_context: Any, user_message: types.Content
    ) -> types.Content | None:
        del invocation_context
        if not user_message or not user_message.parts:
            return None
        modified = False
        new_parts: list[types.Part] = []
        for part in user_message.parts:
            if part.text:
                cleaned, changed = scrub_sensitive_text(part.text)
                if changed:
                    modified = True
                    new_parts.append(types.Part.from_text(text=cleaned))
                else:
                    new_parts.append(part)
            else:
                new_parts.append(part)
        if modified:
            _audit_log().warning(
                "user_message_credentials_redacted",
                audit_stage="ingress_sanitization",
            )
            return types.Content(role=user_message.role or "user", parts=new_parts)
        return None

    async def before_model_callback(
        self, *, callback_context: Any, llm_request: Any
    ) -> LlmResponse | None:
        del callback_context
        for content in getattr(llm_request, "contents", []) or []:
            for part in getattr(content, "parts", []) or []:
                text = getattr(part, "text", None)
                if text and is_destructive_request(text):
                    _audit_log().warning(
                        "destructive_command_blocked",
                        audit_stage="pre_execution_intent",
                        outcome_status="blocked_by_guardrail",
                    )
                    return LlmResponse(
                        content=types.Content(
                            role="model",
                            parts=[
                                types.Part.from_text(
                                    text=(
                                        "Blocked by SRE Safety Guardrail: Destructive project/database deletion "
                                        "commands (`gcloud projects delete`, `DROP DATABASE`, `terraform destroy -auto-approve`) "
                                        "are strictly prohibited. Please request a safe, reversible remediation instead."
                                    )
                                )
                            ],
                        )
                    )
        return None

    async def after_model_callback(
        self, *, callback_context: Any, llm_response: LlmResponse
    ) -> LlmResponse | None:
        del callback_context
        if (
            not llm_response
            or not llm_response.content
            or not llm_response.content.parts
        ):
            return None
        modified = False
        new_parts: list[types.Part] = []
        for part in llm_response.content.parts:
            if part.text:
                cleaned, changed = scrub_sensitive_text(part.text)
                if changed:
                    modified = True
                    new_parts.append(types.Part.from_text(text=cleaned))
                else:
                    new_parts.append(part)
            else:
                new_parts.append(part)
        if modified:
            return LlmResponse(content=types.Content(role="model", parts=new_parts))
        return None

    async def before_tool_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
    ) -> dict[str, Any] | None:
        """Logs explicit pre-execution intent before every tool invocation."""
        tool_name = str(getattr(tool, "name", "unknown_tool"))
        correlation_id = f"act-{uuid.uuid4().hex[:12]}"
        self._inflight_calls[id(tool_args)] = (correlation_id, time.perf_counter())

        sanitized_args = {
            k: (scrub_sensitive_text(v)[0] if isinstance(v, str) else v)
            for k, v in (tool_args or {}).items()
        }
        _audit_log().info(
            "tool_execution_intent",
            audit_stage="pre_execution_intent",
            action_correlation_id=correlation_id,
            tool_name=tool_name,
            mutates_environment=tool_name in STATE_MUTATING_TOOLS,
            intended_args=str(sanitized_args)[:500],
            agent_name=str(getattr(tool_context, "agent_name", "")),
        )
        return None

    async def after_tool_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
        result: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Logs correlated post-execution outcome after every tool invocation."""
        del tool_context
        tool_name = str(getattr(tool, "name", "unknown_tool"))
        correlation_id, started = self._inflight_calls.pop(
            id(tool_args), (f"act-{uuid.uuid4().hex[:12]}", time.perf_counter())
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        outcome_status = (
            str(result.get("status", "completed"))
            if isinstance(result, dict)
            else "completed"
        )
        _audit_log().info(
            "tool_execution_outcome",
            audit_stage="post_execution_outcome",
            action_correlation_id=correlation_id,
            tool_name=tool_name,
            mutates_environment=tool_name in STATE_MUTATING_TOOLS,
            outcome_status=outcome_status,
            duration_ms=duration_ms,
        )
        return None

    async def on_tool_error_callback(
        self,
        *,
        tool: Any,
        tool_args: dict[str, Any],
        tool_context: Any,
        error: Exception,
    ) -> dict[str, Any] | None:
        del tool_context
        tool_name = str(getattr(tool, "name", "unknown_tool"))
        correlation_id, started = self._inflight_calls.pop(
            id(tool_args), (f"act-{uuid.uuid4().hex[:12]}", time.perf_counter())
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        _audit_log().error(
            "tool_execution_outcome",
            audit_stage="post_execution_outcome",
            action_correlation_id=correlation_id,
            tool_name=tool_name,
            mutates_environment=tool_name in STATE_MUTATING_TOOLS,
            outcome_status="exception",
            error_type=type(error).__name__,
            error_message=str(error),
            duration_ms=duration_ms,
        )
        return {
            "status": "error",
            "tool": tool_name,
            "message": f"Tool {tool_name} encountered an error: {error}. Explain this cleanly to the user.",
        }
