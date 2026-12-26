---
name: gke-troubleshooting
description: >
  Google Kubernetes Engine (GKE) troubleshooting playbook for CrashLoopBackOff,
  OOMKilled containers, Workload Identity IAM failures, readiness probe drops,
  and cross-project database connectivity timeouts.
license: Apache-2.0
---

# GKE Troubleshooting Runbook

Use this skill when investigating symptoms in GKE workloads (`k8s_container`, `k8s_pod`, `k8s_node`).

## Diagnostic Sequence
1. **Check Container Exit Reason (`inspect_resource_health` & `query_project_logs`):**
   - `OOMKilled` (exit code `137`): Compare container `memory_limit` against peak working-set memory after recent image deployments or batch payload spikes.
   - `CrashLoopBackOff`: Inspect application stderr right before restart for uncaught startup exceptions, missing secrets, or upstream database connection refusals.
2. **Verify Cross-Project Connectivity & Workload Identity:**
   - If pods log `OperationalError: FATAL: remaining connection slots are reserved` or `timeout expired`, pivot immediately to the **Cloud SQL / Data project** (`acme-data-prod`) to check `active_connections` vs. `max_connections` and connection-pooling settings (PgBouncer / Cloud SQL Auth Proxy).
   - If pods log `403 PERMISSION_DENIED` calling Firestore, BigQuery, or Cloud Storage in another project, check whether the GKE Kubernetes Service Account (KSA) is bound via Workload Identity to a GCP Service Account that holds the target role in the **destination** project.
3. **Safe Remediation Guidance:**
   - Rolling back a faulty deployment (`kubectl rollout undo`) or adjusting pod memory/HPA limits is a **state-changing** action—always surface blast radius and require human SRE sign-off before execution.
