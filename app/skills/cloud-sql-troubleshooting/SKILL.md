---
name: cloud-sql-troubleshooting
description: >
  Google Cloud SQL (PostgreSQL / MySQL) and Firestore troubleshooting playbook
  for max_connections exhaustion, lock contention, high replication lag, IAM
  database authentication errors, and unpooled client storms.
license: Apache-2.0
---

# Cloud SQL & Managed Database Troubleshooting Runbook

Use this skill when investigating `cloudsql_database` or `firestore_database` errors in a dedicated data project.

## Diagnostic Sequence
1. **Connection Pool Saturation (`FATAL: remaining connection slots are reserved`):**
   - Inspect `active_connections` vs. `max_connections` via `inspect_resource_health`.
   - Identify which upstream compute workload (`GKE` job, `Cloud Run` revision, or `GCE` batch worker) deployed recently without connection pooling (`pool_size` * `replicas` > `max_connections`).
2. **Lock Contention & Slow Queries:**
   - Look for long-running DDL (`ALTER TABLE` holding `AccessExclusiveLock`) or unindexed full-table scans coinciding with latency spikes.
3. **Remediation & Prevention Best Practices:**
   - Immediate mitigation: Roll back or throttle the unpooled batch/worker deployment and/or raise `max_connections` within instance memory headroom (requires SRE HITL approval).
   - Permanent prevention: Deploy PgBouncer / Cloud SQL Auth Proxy pooling, enforce per-service connection budgets, and alert at `80%` `database/postgresql/num_backends`.
