# CloudPulse (`gcp-sre-rca-agent`) — Cross-Project GCP Troubleshooting & Official SRE RCA Agent

**CloudPulse** is an enterprise Site Reliability Engineering (SRE) agent built on **Google Agent Development Kit (ADK 2.x)** that diagnoses multi-project Google Cloud incidents across **Cloud Run**, **GKE**, **Compute Engine**, **Cloud SQL**, and **Firestore**, ingests user-provided **system architecture documents**, gates state-changing production fixes behind **Human-in-the-Loop (`RequestInput`)** approval, and generates standardized **Official Google-SRE Postmortem / Root Cause Analysis (`RCA.md`)** reports.

> **Synthetic & Public-Safe by Design:** Ships with a deterministic **Dual-Mode Telemetry Store & 1-Click Incident Simulator** (`TELEMETRY_MODE=synthetic` default) modeling a 3-project hub-and-spoke topology (`acme-edge-prod`, `acme-compute-prod`, `acme-data-prod`) with zero cloud credentials required for local runs, CI, or automated evaluation—while supporting live `google-cloud-logging` queries via `TELEMETRY_MODE=gcp`.

---

## Problem & Solution

Modern enterprise Google Cloud deployments split workloads across isolated projects (serverless ingress in an edge project, GKE/GCE microservices in a compute project, and Cloud SQL/Firestore in a restricted data project). During an outage, on-call engineers lose critical minutes manually pivoting logs, metrics, IAM bindings, and trace IDs across projects—and then spend hours writing postmortems.

**CloudPulse (`gcp-sre-rca-agent`)** solves this end-to-end:
1. **Architecture-Aware Context:** Engineers upload or paste their system's architecture topology (`Markdown`, `Mermaid`, `Terraform`), persisted across sessions via **ADK `user:` Artifacts** and **Vertex AI Memory Bank**.
2. **Parallel Cross-Project Investigation (`Workflow` + `JoinNode`):** Investigates Edge/Compute (`Cloud Run`, `GKE`, `GCE`) and Data/IAM (`Cloud SQL`, `Firestore`, cross-project Service Accounts) **simultaneously**, dynamically loading `SKILL.md` troubleshooting runbooks on demand via ADK **`SkillToolset`**.
3. **Human-Gated Remediations (`RequestInput` HITL):** Read-only diagnostics complete in a single turn (compatible with **Gemini Enterprise**, **Agent Runtime Playground**, and **A2A**), while live remediations (rollbacks, pod restarts, DB pool scaling, IAM grants) pause for **SRE Lead sign-off**.
4. **Official Google-SRE RCA Generation:** Produces blameless, structured postmortems (Executive Summary, Severity, Blast Radius, Correlated UTC Timeline, 5 Whys, and Prevent/Detect/Mitigate Action Items) ready for 1-click `.md` download.

---

## Architecture

```mermaid
flowchart TD
    User["On-Call Engineer<br/>(Gemini Enterprise / SRE Console UI / A2A)"] --> Intake["intake_router<br/>(Secret Scrubbing + Destructive Guard + Intent Router)"]
    Intake -->|"ONBOARDING<br/>(Fast Lite Tier)"| Onboard["onboarding_agent<br/>(gemini-3.5-flash-lite + PreloadMemoryTool)"]
    Intake -->|"INVESTIGATE<br/>(Parallel Flash Tier)"| Comp["compute_investigator<br/>(gemini-3.5-flash + SkillToolset)"]
    Intake -->|"INVESTIGATE<br/>(Parallel Flash Tier)"| Data["data_iam_investigator<br/>(gemini-3.5-flash + SkillToolset)"]
    Comp --> Join["JoinNode: merge_findings"]
    Data --> Join
    Join --> TierRouter["route_synthesis_by_complexity<br/>(Dynamic Model Tier Router)"]
    TierRouter -->|"DEEP_PRO_TIER<br/>(Multi-Project / SEV-1)"| ProSynth["deep_rca_synthesizer<br/>(gemini-3.1-pro-preview)"]
    TierRouter -->|"STANDARD_FLASH_TIER<br/>(Single-Service Advisory)"| StdSynth["standard_rca_synthesizer<br/>(gemini-3.5-flash)"]
    ProSynth --> Format["format_and_route_rca<br/>(Renders Official SRE RCA Markdown)"]
    StdSynth --> Format
    Format -->|"COMPLETE<br/>(Read-Only RCA)"| Done["finalize_read_only_rca"]
    Format -->|"NEEDS_APPROVAL<br/>(Remediation Requested)"| HITL["request_sre_approval<br/>(ADK RequestInput Pause)"]
    HITL -->|"SRE Lead Approve / Reject<br/>(SRE Console UI)"| Exec["process_remediation_decision<br/>(Appends Audit Trail to RCA)"]
```

### Engineering Pillars Implemented

| Pillar | Implementation in This Repository |
| :--- | :--- |
| **Tool & Interface Design** | 6 typed tools in `app/tools.py` returning structured dicts on bad input/no match; native ADK **`SkillToolset`** loading 4 Apache-2.0 `SKILL.md` runbooks (`app/skills/`); **A2A v0.3/1.0 Agent Card** (`/a2a/app/.well-known/agent-card.json`); standalone **FastAPI SRE Incident Console** (`sre_console/`). |
| **Context & Memory** | **`VertexAiMemoryBankService`** (`PreloadMemoryTool` + `after_agent_callback`), persistent `user:` **ADK Artifacts** (`user:system_architecture.md`, `user:RCA-<ID>.md`), `EventsCompactionConfig(token_threshold=32000)`, and `static_instruction` prefix caching. |
| **Orchestration & Logic** | ADK 2.x **`Workflow` graph** combining deterministic Python triage, **3-tier strategic model routing** (`gemini-3.5-flash-lite` for onboarding & compaction, `gemini-3.5-flash` for parallel tool-heavy investigators & localized advisories, and dynamic complexity routing to `gemini-3.1-pro-preview` for multi-project / `SEV-1` 5-Whys synthesis), **parallel specialist fan-out (`JoinNode`)**, **`RequestInput` HITL**, and runner-wide **`SreSafetyPlugin`** guardrails. |
| **Observability & Tracing** | Dedicated **`structlog`** JSON pipeline (`app/structured_logging.py`) with **OpenTelemetry** `trace_id`/`span_id` correlation & secret redaction; explicit **pre-execution `intent` vs. post-execution `outcome` audit logging** across every tool (`before_tool_callback` / `after_tool_callback` correlated by `action_correlation_id`) and environment state change (`execute_environment_remediation` capturing `pre_change_state`, `state_diff` & `verification_passed`). |
| **Infrastructure & CI/CD** | Complete **Terraform** (`deployment/terraform/single-project` & `deployment/terraform/cicd` with Workload Identity Federation), **GitHub Actions CI/CD** (`.github/workflows/pr_checks.yaml`, `staging.yaml`, `deploy-to-prod.yaml`), non-root `Dockerfile` (`uid 10001`), and Cloud Run + IAP frontend Dockerfile (`sre_console/Dockerfile`). |

---

## Project Structure

```text
gcp-sre-rca-agent/
├── app/
│   ├── agent.py                  # ADK 2.x Parallel Workflow, JoinNode, HITL & App config
│   ├── tools.py                  # Cross-project log/health/trace, architecture & RCA tools
│   ├── telemetry_store.py        # Dual-mode (synthetic + live Cloud Logging) store & simulator
│   ├── safety_plugin.py          # Runner-wide BasePlugin secret scrubber & safety guardrail
│   ├── fast_api_app.py           # ADK FastAPI + A2A + Reasoning Engine serving entrypoint
│   ├── skills/                   # Runtime SKILL.md runbooks loaded via ADK SkillToolset
│   │   ├── gke-troubleshooting/SKILL.md
│   │   ├── cloud-run-troubleshooting/SKILL.md
│   │   ├── cloud-sql-troubleshooting/SKILL.md
│   │   └── gce-iam-networking/SKILL.md
│   └── app_utils/                # Shared session/artifact/memory services & A2A/runtime adapters
├── sre_console/                  # Glassmorphism SRE Incident, Architecture & HITL Console UI
│   ├── main.py                   # Hybrid (Local Runner or Remote Agent Runtime) FastAPI backend
│   ├── static/index.html         # 1-Click Incident Simulator, HITL Queue & RCA .md Downloader
│   └── Dockerfile                # Standalone Cloud Run container for the SRE Console
├── examples/architectures/       # Sample multi-project architecture docs to upload/test
├── deployment/terraform/         # Single-project & WIF CI/CD Terraform modules
├── .github/workflows/            # GitHub Actions PR lint/test, staging & prod deploy pipelines
└── tests/                        # Unit, parallel workflow + HITL integration, and LLM-judge evals
```

---

## Quickstart

### 1. Install Dependencies
```bash
uv sync --extra eval --extra lint
cp .env.example .env
# Edit .env with your GOOGLE_CLOUD_PROJECT (or GEMINI_API_KEY for AI Studio)
```

### 2. Launch the Interactive SRE Incident Console UI (1-Click Simulator + RCA Download)
```bash
uv run uvicorn sre_console.main:app --host 0.0.0.0 --port 8080
```
Open **`http://localhost:8080`** to:
- Click **Diagnose + RCA** on any of the 3 built-in multi-project outages (`INC-2026-001` DB Pool Exhaustion, `INC-2026-002` Cross-Project IAM Denied, `INC-2026-003` GKE OOMKilled),
- Load or upload a system architecture document (`examples/architectures/acme_commerce_multi_project.md`),
- Click **Diagnose + HITL Fix** to trigger a paused `RequestInput` remediation and approve/reject it in the queue, and
- Click **Download Official RCA (.md)** to export the postmortem!

### 3. Run via CLI or ADK Web Playground
```bash
agents-cli run "Checkout requests on checkout-api in acme-edge-prod are returning HTTP 503 on trace-9941a. Investigate across projects and generate an official SRE RCA."
# Or open ADK Web UI:
agents-cli playground
```

### 4. Lint, Test & Run LLM-as-a-Judge Evaluations
```bash
agents-cli lint
uv run pytest tests/unit tests/integration/test_agent.py
agents-cli eval run
```

### 5. Deploy to Vertex AI Agent Runtime & Publish to Gemini Enterprise
```bash
# Deploy with cryptographic SPIFFE Agent Identity & OpenTelemetry tracing
agents-cli deploy --agent-identity --region us-central1

# Publish natively to Gemini Enterprise
agents-cli publish gemini --registration-type adk -i
```

---

## License
Apache License 2.0
