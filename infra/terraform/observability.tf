# Cloud Logging log-based metrics and alerting for Security Guardrails & HITL events.

resource "google_logging_metric" "guardrail_blocks" {
  project     = var.project_id
  name        = "${var.service_name}_guardrail_blocks"
  description = "Counts prompts blocked by Meridian Security Guardrail."
  filter      = "jsonPayload.metadata.event_type=\"guardrail_prompt_blocked\" OR jsonPayload.metadata.event_type=\"api_prompt_blocked\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_logging_metric" "hitl_paused_actions" {
  project     = var.project_id
  name        = "${var.service_name}_hitl_paused_actions"
  description = "Counts high-stakes tool calls paused for Human-in-the-Loop approval."
  filter      = "jsonPayload.metadata.event_type=\"hitl_paused\""

  metric_descriptor {
    metric_kind = "DELTA"
    value_type  = "INT64"
  }

  depends_on = [google_project_service.enabled_apis]
}

resource "google_monitoring_alert_policy" "guardrail_spike_alert" {
  project      = var.project_id
  display_name = "Meridian Release Guard — Prompt Injection Spike"
  combiner     = "OR"

  conditions {
    display_name = "Guardrail blocks > 5 in 5 minutes"
    condition_threshold {
      filter          = "metric.type=\"logging.googleapis.com/user/${google_logging_metric.guardrail_blocks.name}\" AND resource.type=\"cloud_run_revision\""
      comparison      = "COMPARISON_GT"
      threshold_value = 5
      duration        = "300s"
      aggregations {
        alignment_period   = "300s"
        per_series_aligner = "ALIGN_SUM"
      }
    }
  }

  depends_on = [google_logging_metric.guardrail_blocks]
}
