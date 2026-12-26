# Payments Settlement Pipeline — Cross-Project IAM Architecture

## Topology
- **Compute Project (`acme-compute-prod`):**
  - Managed Instance Group `settlement-mig-us-c1` runs `settlement-runner`.
  - Attached Service Account: `settlement-sa@acme-compute-prod.iam.gserviceaccount.com`.
- **Data Project (`acme-data-prod`):**
  - Cloud Firestore Native database `(default)` hosts collection `settlement-ledger`.
  - **Required Cross-Project IAM Binding:** `settlement-sa@acme-compute-prod.iam.gserviceaccount.com` MUST be granted `roles/datastore.user` on project **`acme-data-prod`** (granting it only on `acme-compute-prod` causes `403 PERMISSION_DENIED` on `datastore.entities.create`).
