# Acme Commerce — Multi-Project GCP Production Architecture

## 1. Overview
Acme Commerce runs a 3-project hub-and-spoke Google Cloud topology separating public serverless ingress, Kubernetes/VM application compute, and stateful transactional databases.

```mermaid
flowchart LR
    User["Internet Clients"] --> CR["Cloud Run: checkout-api<br/>(acme-edge-prod)"]
    CR -->|"Shared VPC ILB (gRPC)"| OW["GKE: order-worker<br/>(acme-compute-prod)"]
    CR -->|"Shared VPC ILB (gRPC)"| RW["GKE: recommendation-worker<br/>(acme-compute-prod)"]
    BS["GKE: order-batch-sync<br/>(acme-compute-prod)"] -->|"Private Service Access :5432"| PG[("Cloud SQL Postgres: orders-pg-prod<br/>(acme-data-prod, max_connections=100)")]
    OW -->|"Private Service Access :5432"| PG
    SR["GCE MIG: settlement-runner<br/>(acme-compute-prod)"] -->|"Firestore API"| FS[("Firestore Native: settlement-ledger<br/>(acme-data-prod)")]
```

## 2. Project Inventory & SLOs
| GCP Project ID | Tier | Hosted Workloads | Dependencies & Auth | SLO Target |
| :--- | :--- | :--- | :--- | :--- |
| `acme-edge-prod` | Edge Serverless | `checkout-api` (Cloud Run, `us-central1`) | Calls `order-worker` & `recommendation-worker` in `acme-compute-prod` | `99.95%` availability, `p99 < 800ms` |
| `acme-compute-prod` | Compute (GKE + GCE) | `order-worker`, `order-batch-sync`, `recommendation-worker` (GKE), `settlement-runner` (GCE MIG) | Connects to `orders-pg-prod` (`10.24.0.15:5432`) and `settlement-ledger` in `acme-data-prod` | `99.90%` task success |
| `acme-data-prod` | Stateful Data | `orders-pg-prod` (Cloud SQL PG16, `max_connections=100`), `settlement-ledger` (Firestore Native) | Requires cross-project IAM in `acme-data-prod` (`roles/cloudsql.client`, `roles/datastore.user`) | `99.99%` durability |

## 3. Operational Guardrails
- Connection budget on `orders-pg-prod`: `order-worker` (max 40), `order-batch-sync` (max 20 via PgBouncer), reserved admin/buffer (40).
- All state-changing production actions (revision rollbacks, pod memory limit changes, Cloud SQL flag updates, cross-project IAM grants) require **SRE Lead Human-in-the-Loop approval**.
