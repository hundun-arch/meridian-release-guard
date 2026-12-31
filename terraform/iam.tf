# Least-privilege workload identity for Meridian Release Guard.
# Never grants broad primitive roles (Owner/Editor).

resource "google_service_account" "agent_runtime" {
  project      = var.project_id
  account_id   = "${var.service_name}-sa"
  display_name = "Meridian Release Guard ADK Runtime Service Account"
}

locals {
  runtime_roles = toset([
    "roles/aiplatform.user",
    "roles/logging.logWriter",
    "roles/cloudtrace.agent",
    "roles/monitoring.metricWriter",
    "roles/dlp.user",
  ])
}

resource "google_project_iam_member" "runtime_least_privilege" {
  for_each = local.runtime_roles
  project  = var.project_id
  role     = each.value
  member   = "serviceAccount:${google_service_account.agent_runtime.email}"
}
