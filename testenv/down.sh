#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_NAME="${TEST_COMPOSE_PROJECT:-onboarding-test}"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.test.yml"
ENV_FILE="${SCRIPT_DIR}/.env.test"

echo "[testenv] Stopping and removing test containers & volumes..."
if [[ -f "${ENV_FILE}" ]]; then
  docker compose -p "${PROJECT_NAME}" --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" --profile sidecar down -v --remove-orphans || true
else
  docker compose -p "${PROJECT_NAME}" -f "${COMPOSE_FILE}" --profile sidecar down -v --remove-orphans || true
fi

rm -f "${SCRIPT_DIR}/dms-config/ldap-forward.cf" "${ENV_FILE}"
rm -rf "${SCRIPT_DIR}/dms-config/ssl" "${SCRIPT_DIR}/.runtime"
echo "[testenv] Cleaned."
