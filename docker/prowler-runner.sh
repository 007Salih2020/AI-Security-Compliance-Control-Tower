#!/bin/sh
set -eu

OUTPUT_DIR="${PROWLER_OUTPUT_DIR:-/output}"
PROVIDER="$(printf '%s' "${PROWLER_PROVIDER:-azure}" | tr '[:upper:]' '[:lower:]')"
OUTPUT_FILENAME_PREFIX="${PROWLER_OUTPUT_FILENAME_PREFIX:-controllens-${PROVIDER}-security}"
# Prowler may append when a filename is reused.  A per-run filename keeps each
# report valid JSON and lets the Control Tower select the newest scan cleanly.
OUTPUT_FILENAME="${OUTPUT_FILENAME_PREFIX}-$(date -u '+%Y%m%dT%H%M%SZ')"

# The official v5 image keeps the CLI in its project virtual environment and
# normally exposes it through the image ENTRYPOINT. This wrapper replaces that
# entrypoint, so resolve the packaged executable explicitly. Retain the PATH
# fallback for older/newer compatible images.
if [ -x "/home/prowler/.venv/bin/prowler" ]; then
  PROWLER_COMMAND="/home/prowler/.venv/bin/prowler"
elif command -v prowler >/dev/null 2>&1; then
  PROWLER_COMMAND="$(command -v prowler)"
else
  echo "Prowler CLI executable was not found in the container image." >&2
  exit 127
fi

mkdir -p "${OUTPUT_DIR}"

case "${PROVIDER}" in
  azure)
    if [ -n "${AZURE_CLIENT_ID:-}" ] && [ -n "${AZURE_CLIENT_SECRET:-}" ] && [ -n "${AZURE_TENANT_ID:-}" ]; then
      AUTH_FLAG="--sp-env-auth"
    elif [ "${PROWLER_USE_MANAGED_IDENTITY:-false}" = "true" ]; then
      AUTH_FLAG="--managed-identity-auth"
    elif [ "${PROWLER_USE_AZ_CLI_AUTH:-false}" = "true" ]; then
      AUTH_FLAG="--az-cli-auth"
    else
      echo "Skipping Azure Prowler scan because no supported Azure authentication path is configured."
      exit 0
    fi
    set -- "${PROWLER_COMMAND}" azure "${AUTH_FLAG}"
    if [ -n "${AZURE_SUBSCRIPTION_ID:-}" ]; then
      OLD_IFS="${IFS}"
      IFS=","
      set -- "$@" --subscription-ids
      for subscription_id in ${AZURE_SUBSCRIPTION_ID}; do
        trimmed="$(echo "${subscription_id}" | xargs)"
        if [ -n "${trimmed}" ]; then
          set -- "$@" "${trimmed}"
        fi
      done
      IFS="${OLD_IFS}"
    fi
    ;;
  aws)
    if [ -z "${AWS_ACCESS_KEY_ID:-}" ] || [ -z "${AWS_SECRET_ACCESS_KEY:-}" ]; then
      echo "Skipping AWS Prowler scan because AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY are not configured."
      exit 0
    fi
    set -- "${PROWLER_COMMAND}" aws
    if [ -n "${PROWLER_AWS_ROLE_ARN:-}" ]; then
      set -- "$@" --role "${PROWLER_AWS_ROLE_ARN}"
    fi
    if [ -n "${PROWLER_AWS_EXTERNAL_ID:-}" ]; then
      set -- "$@" --external-id "${PROWLER_AWS_EXTERNAL_ID}"
    fi
    ;;
  gcp|google|google-cloud)
    if [ -n "${GOOGLE_APPLICATION_CREDENTIALS:-}" ] && [ -f "${GOOGLE_APPLICATION_CREDENTIALS}" ]; then
      : # Prowler uses Google's Application Default Credentials lookup.
    elif [ -n "${CLOUDSDK_AUTH_ACCESS_TOKEN:-}" ] && [ -n "${GOOGLE_CLOUD_PROJECT:-}" ]; then
      : # Short-lived access-token authentication.
    else
      echo "Skipping GCP Prowler scan because Google credentials are not configured."
      exit 0
    fi
    set -- "${PROWLER_COMMAND}" gcp
    GCP_PROJECT_SCOPE="${GCP_PROJECT_IDS:-${GOOGLE_CLOUD_PROJECT_IDS:-${GOOGLE_CLOUD_PROJECT:-}}}"
    if [ -n "${GCP_PROJECT_SCOPE}" ]; then
      OLD_IFS="${IFS}"
      IFS=","
      set -- "$@" --project-ids
      for project_id in ${GCP_PROJECT_SCOPE}; do
        trimmed="$(echo "${project_id}" | xargs)"
        if [ -n "${trimmed}" ]; then
          set -- "$@" "${trimmed}"
        fi
      done
      IFS="${OLD_IFS}"
    fi
    ;;
  *)
    echo "Unsupported PROWLER_PROVIDER=${PROVIDER}; expected azure, aws, or gcp." >&2
    exit 2
    ;;
esac

set -- "$@" \
  --ignore-exit-code-3 \
  --output-formats json-ocsf csv \
  --output-directory "${OUTPUT_DIR}" \
  --output-filename "${OUTPUT_FILENAME}"

exec "$@"
