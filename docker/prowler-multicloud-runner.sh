#!/bin/sh
set -u

PROVIDERS="${PROWLER_PROVIDERS:-azure,aws}"
PROVIDER_RUNNER="${PROWLER_PROVIDER_RUNNER:-/usr/local/bin/prowler-provider-runner}"
FAILED_PROVIDERS=""
COMPLETED_PROVIDERS=""

OLD_IFS="${IFS}"
IFS=","
for provider in ${PROVIDERS}; do
  provider="$(echo "${provider}" | xargs | tr '[:upper:]' '[:lower:]')"
  [ -n "${provider}" ] || continue

  echo "Starting Prowler provider scan: ${provider}"
  if PROWLER_PROVIDER="${provider}" \
    PROWLER_OUTPUT_FILENAME_PREFIX="controllens-${provider}-security" \
    "${PROVIDER_RUNNER}"; then
    COMPLETED_PROVIDERS="${COMPLETED_PROVIDERS} ${provider}"
  else
    FAILED_PROVIDERS="${FAILED_PROVIDERS} ${provider}"
  fi
done
IFS="${OLD_IFS}"

echo "Completed provider runners:${COMPLETED_PROVIDERS:- none}"
if [ -n "${FAILED_PROVIDERS}" ]; then
  echo "Failed provider runners:${FAILED_PROVIDERS}" >&2
  exit 1
fi
