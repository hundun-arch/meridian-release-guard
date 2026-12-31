#!/usr/bin/env bash
# Deploy Meridian Release Guard via Google Agents CLI, ADK CLI, or Cloud Run + Terraform.
# Usage:
#   ./scripts/deploy.sh --target agent-engine --project <PROJECT_ID> --region us-central1
#   ./scripts/deploy.sh --target cloud-run    --project <PROJECT_ID> --region us-central1
set -euo pipefail

TARGET="agent-engine"
PROJECT_ID="${GOOGLE_CLOUD_PROJECT:-}"
REGION="${GOOGLE_CLOUD_LOCATION:-us-central1}"
SERVICE_NAME="meridian-release-guard"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --target) TARGET="$2"; shift 2 ;;
    --project) PROJECT_ID="$2"; shift 2 ;;
    --region) REGION="$2"; shift 2 ;;
    *) echo "Unknown flag: $1" >&2; exit 1 ;;
  esac
done

if [[ -z "$PROJECT_ID" ]]; then
  echo "ERROR: Pass --project <PROJECT_ID> or set GOOGLE_CLOUD_PROJECT." >&2
  exit 1
fi

echo "[1/3] Running pre-deploy public hygiene & unit test gate..."
python3 scripts/check_public_hygiene.py
pytest -q

if [[ "$TARGET" == "agent-engine" ]]; then
  echo "[2/3] Deploying ADK agent to Vertex AI Agent Engine..."
  if command -v google-agents-cli >/dev/null 2>&1; then
    google-agents-cli deploy \
      --project "$PROJECT_ID" \
      --region "$REGION" \
      --agent-directory agent
  elif command -v adk >/dev/null 2>&1; then
    adk deploy agent_engine \
      --project "$PROJECT_ID" \
      --region "$REGION" \
      --display_name "Meridian Release Guard" \
      agent
  else
    echo "ERROR: Install google-agents-cli or google-adk before deploying." >&2
    exit 1
  fi
elif [[ "$TARGET" == "cloud-run" ]]; then
  echo "[2/3] Building container image and applying Terraform IaC for Cloud Run..."
  IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${SERVICE_NAME}-containers/${SERVICE_NAME}:latest"
  gcloud builds submit --project "$PROJECT_ID" --tag "$IMAGE_URI" .
  terraform -chdir=infra/terraform init
  terraform -chdir=infra/terraform apply -auto-approve \
    -var="project_id=${PROJECT_ID}" \
    -var="region=${REGION}" \
    -var="container_image=${IMAGE_URI}"
else
  echo "ERROR: Unsupported target '${TARGET}'. Use 'agent-engine' or 'cloud-run'." >&2
  exit 1
fi

echo "[3/3] Deployment flow completed cleanly."
