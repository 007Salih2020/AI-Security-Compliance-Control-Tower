#!/usr/bin/env bash

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "${ROOT_DIR}"

log() {
  printf '\n[%s] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*"
}

require_command() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "Missing required command: $1" >&2
    exit 1
  fi
}

load_env_file() {
  local env_file="$1"
  local line key value

  [[ -f "${env_file}" ]] || return 0

  while IFS= read -r line || [[ -n "${line}" ]]; do
    line="${line%$'\r'}"
    [[ -z "${line}" ]] && continue
    [[ "${line}" == \#* ]] && continue
    [[ "${line}" != *=* ]] && continue

    key="${line%%=*}"
    value="${line#*=}"

    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    [[ -z "${key}" ]] && continue

    export "${key}=${value}"
  done < "${env_file}"
}

az_cli() {
  AZURE_CONFIG_DIR="${AZURE_CONFIG_DIR}" az "$@" --only-show-errors
}

require_command az
require_command docker

load_env_file "${ROOT_DIR}/.env"

AZURE_CONFIG_DIR="${AZURE_CONFIG_DIR:-${HOME}/.azure}"
TENANT_ID="${TENANT_ID:-${AZURE_TENANT_ID:-}}"
SUBSCRIPTION="${SUBSCRIPTION:-${SUBSCRIPTION_ID:-${AZURE_SUBSCRIPTION_ID:-}}}"
REGISTRY_NAME="${REGISTRY_NAME:-}"
RESOURCE_GROUP="${RESOURCE_GROUP:-}"
WEBAPP_NAME="${WEBAPP_NAME:-}"
IMAGE_REPOSITORY="${IMAGE_REPOSITORY:-control-tower}"
IMAGE_TAG="${IMAGE_TAG:-v1}"
PLATFORM="${PLATFORM:-linux/amd64}"
CONTEXT="${CONTEXT:-.}"

LOCAL_IMAGE="${IMAGE_REPOSITORY}:${IMAGE_TAG}"

for setting in SUBSCRIPTION REGISTRY_NAME RESOURCE_GROUP WEBAPP_NAME; do
  if [[ -z "${!setting}" ]]; then
    echo "Set ${setting} in your environment or .env before deploying." >&2
    exit 1
  fi
done
if [[ "${SUBSCRIPTION}" == *,* ]]; then
  echo "SUBSCRIPTION must identify one deployment subscription." >&2
  exit 1
fi

mkdir -p "${AZURE_CONFIG_DIR}"
docker buildx version >/dev/null

if ! az_cli account show >/dev/null 2>&1; then
  log "Azure CLI session not found; starting login"
  if [[ -n "${TENANT_ID}" ]]; then
    az_cli login --tenant "${TENANT_ID}" --use-device-code >/dev/null
  else
    az_cli login --use-device-code >/dev/null
  fi
fi

log "Selecting Azure subscription ${SUBSCRIPTION}"
az_cli account set --subscription "${SUBSCRIPTION}"

log "Resolving Azure Container Registry ${REGISTRY_NAME}"
LOGIN_SERVER="$(az_cli acr show --name "${REGISTRY_NAME}" --resource-group "${RESOURCE_GROUP}" --query loginServer -o tsv)"
REMOTE_IMAGE="${LOGIN_SERVER}/${IMAGE_REPOSITORY}:${IMAGE_TAG}"

log "Logging into ACR ${LOGIN_SERVER}"
az_cli acr login --name "${REGISTRY_NAME}" >/dev/null

log "Building Docker image ${LOCAL_IMAGE}"
docker buildx build --no-cache --platform "${PLATFORM}" -t "${LOCAL_IMAGE}" --load "${CONTEXT}"

log "Tagging image as ${REMOTE_IMAGE}"
docker tag "${LOCAL_IMAGE}" "${REMOTE_IMAGE}"

log "Pushing ${REMOTE_IMAGE}"
docker push "${REMOTE_IMAGE}"

log "Checking target web app ${WEBAPP_NAME}"
az_cli webapp show --name "${WEBAPP_NAME}" --resource-group "${RESOURCE_GROUP}" >/dev/null

log "Updating web app container image"
az_cli webapp config container set \
  --name "${WEBAPP_NAME}" \
  --resource-group "${RESOURCE_GROUP}" \
  --container-image-name "${REMOTE_IMAGE}" \
  --output none

log "Restarting web app ${WEBAPP_NAME}"
az_cli webapp restart \
  --name "${WEBAPP_NAME}" \
  --resource-group "${RESOURCE_GROUP}" \
  --output none

DEFAULT_HOSTNAME="$(az_cli webapp show --name "${WEBAPP_NAME}" --resource-group "${RESOURCE_GROUP}" --query defaultHostName -o tsv)"

log "Deployment complete"
echo "Subscription : ${SUBSCRIPTION}"
echo "ACR          : ${REGISTRY_NAME} (${LOGIN_SERVER})"
echo "Web app      : ${WEBAPP_NAME}"
echo "Image        : ${REMOTE_IMAGE}"
echo "URL          : https://${DEFAULT_HOSTNAME}"
