---
name: cloud-run-troubleshooting
description: >
  Google Cloud Run troubleshooting playbook for HTTP 503/504 gateway errors,
  revision cold starts, concurrency saturation, container startup failures,
  and upstream service timeouts across projects.
license: Apache-2.0
---

# Cloud Run Troubleshooting Runbook

Use this skill when investigating `cloud_run_revision` HTTP 5xx spikes, latency regressions, or failed rollouts.

## Diagnostic Sequence
1. **Distinguish Edge Saturation vs. Downstream Dependency Failure:**
   - **HTTP 504 (`Upstream request timeout`) / HTTP 503 with normal CPU & memory:** Usually caused by a downstream GKE API or Cloud SQL database hanging—extract the `trace_id` and call `correlate_cross_project_trace` to pinpoint which downstream project/span stalled.
   - **HTTP 503 (`The request was aborted because there was no available instance`):** Check `max_instances` cap, `container_concurrency`, or startup probe failures on a newly deployed revision.
2. **Check Recent Revision Deployments:**
   - Compare incident start time (`UTC`) against the `deployed_at` timestamp of the active Cloud Run revision and downstream worker deployments.
3. **Safe Remediation Guidance:**
   - Traffic shifting (`gcloud run services update-traffic --to-revisions=...`) is fast and low-blast-radius, but still requires human SRE approval when automated.
