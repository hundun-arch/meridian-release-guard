output "service_url" {
  description = "Deployed Cloud Run service URI."
  value       = google_cloud_run_v2_service.release_guard.uri
}

output "runtime_service_account" {
  description = "Least-privilege IAM Service Account assigned to the agent."
  value       = google_service_account.agent_runtime.email
}

output "artifact_registry_repository" {
  description = "Artifact Registry repository path."
  value       = google_artifact_registry_repository.agent_repo.id
}
