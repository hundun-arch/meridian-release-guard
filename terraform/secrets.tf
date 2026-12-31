# Google Cloud Secret Manager resources for zero-hardcoded-credential posture.

resource "google_secret_manager_secret" "approval_webhook_token" {
  project   = var.project_id
  secret_id = "${var.service_name}-approval-webhook-token"

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret" "advisory_channel_token" {
  project   = var.project_id
  secret_id = "${var.service_name}-advisory-channel-token"

  replication {
    auto {}
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_secret_manager_secret_iam_member" "agent_secret_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.approval_webhook_token.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agent_runtime.email}"
}

resource "google_secret_manager_secret_iam_member" "agent_advisory_secret_accessor" {
  project   = var.project_id
  secret_id = google_secret_manager_secret.advisory_channel_token.secret_id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agent_runtime.email}"
}
