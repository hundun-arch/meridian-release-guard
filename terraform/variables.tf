variable "project_id" {
  description = "Google Cloud Project ID where Meridian Release Guard will be deployed."
  type        = string
}

variable "region" {
  description = "Primary Google Cloud region for Cloud Run and Artifact Registry."
  type        = string
  default     = "us-central1"
}

variable "service_name" {
  description = "Cloud Run service and workload identifier."
  type        = string
  default     = "meridian-release-guard"
}

variable "container_image" {
  description = "Artifact Registry container image URI to deploy."
  type        = string
}

variable "model_fast" {
  description = "Fast Gemini model ID for diagnostic extraction and critique."
  type        = string
  default     = "gemini-2.5-flash"
}

variable "model_reasoning" {
  description = "Reasoning Gemini model ID for remediation planning and coordination."
  type        = string
  default     = "gemini-2.5-pro"
}
