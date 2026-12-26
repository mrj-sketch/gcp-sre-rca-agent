---
name: gce-iam-networking
description: >
  Google Compute Engine (GCE), Shared VPC firewall/Cloud NAT egress, and
  cross-project IAM / Service Account permission troubleshooting playbook.
license: Apache-2.0
---

# Compute Engine, VPC Networking & Cross-Project IAM Runbook

Use this skill when investigating `gce_instance` connectivity drops, VPC firewall/NAT blocks, or cross-project `403 PERMISSION_DENIED` / `401 UNAUTHENTICATED` errors.

## Diagnostic Sequence
1. **Cross-Project IAM Audit (`protoPayload.status.code=7` / `PERMISSION_DENIED`):**
   - Identify the **caller principal** (`serviceAccount:...` or SPIFFE `principal://...`) in the compute project and verify whether IAM bindings exist in the **resource host project** (a common hub-and-spoke mistake is granting `roles/datastore.user` or `roles/cloudsql.client` in the compute project instead of the data project!).
2. **VPC Firewall & Cloud NAT Egress Drops:**
   - Check VPC Flow Logs / firewall hit logs for `DENIED` egress on ports `5432`, `443`, or internal load balancer VIPs, or Cloud NAT `OUT_OF_RESOURCES` port exhaustion on GCE worker VMs.
3. **Least-Privilege Remediation:**
   - Always recommend the narrowest predefined role (`roles/datastore.user`, `roles/cloudsql.client`, `roles/logging.viewer`) on the target resource/project—never `roles/owner` or `roles/editor`.
