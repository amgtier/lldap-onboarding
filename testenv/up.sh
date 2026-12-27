#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_NAME="${TEST_COMPOSE_PROJECT:-onboarding-test}"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.test.yml"
ENV_FILE="${SCRIPT_DIR}/.env.test"

# Generate deterministic-safe alphanumeric test secrets if not already present
if [[ ! -f "${ENV_FILE}" ]]; then
  gen_alnum() {
    python3 -c "import secrets, string; alphabet = string.ascii_letters + string.digits; print(''.join(secrets.choice(alphabet) for _ in range(32)))"
  }
  cat > "${ENV_FILE}" <<EOF
TEST_LLDAP_JWT_SECRET=$(gen_alnum)
TEST_LLDAP_KEY_SEED=$(gen_alnum)
TEST_LLDAP_ADMIN_PW=$(gen_alnum)
TEST_BIND_USER_PW=$(gen_alnum)
TEST_ONBOARDING_BOT_PW=$(gen_alnum)
TEST_M0_USER_PW=$(gen_alnum)
TEST_WEB_CSRF_SECRET=$(gen_alnum)$(gen_alnum)
TEST_INTERNAL_AUTH_TOKEN=$(gen_alnum)$(gen_alnum)
EOF
  chmod 600 "${ENV_FILE}"
fi

# Ensure TEST_INTERNAL_AUTH_TOKEN exists for existing .env.test files
if ! grep -q '^TEST_INTERNAL_AUTH_TOKEN=' "${ENV_FILE}"; then
  python3 -c "import secrets; print('TEST_INTERNAL_AUTH_TOKEN=' + secrets.token_hex(32))" >> "${ENV_FILE}"
fi

# shellcheck disable=SC1090
set -a
source "${ENV_FILE}"
set +a

# Render ldap-forward.cf from template with test bind_user password
sed "s|__TEST_BIND_USER_PW__|${TEST_BIND_USER_PW}|g" \
  "${SCRIPT_DIR}/dms-config/ldap-forward.cf.template" \
  > "${SCRIPT_DIR}/dms-config/ldap-forward.cf"
chmod 600 "${SCRIPT_DIR}/dms-config/ldap-forward.cf"

# Generate ephemeral test-only TLS certificate for STARTTLS on submission port 587
SSL_DIR="${SCRIPT_DIR}/dms-config/ssl"
if [[ ! -f "${SSL_DIR}/cert.pem" || ! -f "${SSL_DIR}/key.pem" ]]; then
  mkdir -p "${SSL_DIR}"
  openssl req -x509 -newkey rsa:2048 -nodes \
    -keyout "${SSL_DIR}/key.pem" \
    -out "${SSL_DIR}/cert.pem" \
    -days 7 \
    -subj "/CN=mail.vatroc.net" >/dev/null 2>&1
  chmod 600 "${SSL_DIR}/key.pem"
fi

echo "[testenv] Starting lldap and mailpit..."
docker compose -p "${PROJECT_NAME}" --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" up -d lldap mailpit

echo "[testenv] Waiting for lldap HTTP endpoint..."
for i in $(seq 1 60); do
  if curl -fsS http://127.0.0.1:17170/health >/dev/null 2>&1; then
    echo "[testenv] lldap is ready."
    break
  fi
  if [[ "$i" -eq 60 ]]; then
    echo "[testenv] ERROR: lldap did not become ready in time." >&2
    exit 1
  fi
  sleep 1
done

if [[ -f "${SCRIPT_DIR}/bootstrap_lldap.py" ]]; then
  echo "[testenv] Bootstrapping LLDAP schema, service accounts, and M0 test user..."
  python3 "${SCRIPT_DIR}/bootstrap_lldap.py" \
    --lldap-url "http://127.0.0.1:17170" \
    --admin-user "admin" \
    --admin-pass "${TEST_LLDAP_ADMIN_PW}" \
    --bind-user-pass "${TEST_BIND_USER_PW}" \
    --bot-pass "${TEST_ONBOARDING_BOT_PW}" \
    --m0-user-pass "${TEST_M0_USER_PW}"
fi

echo "[testenv] Starting mailserver..."
docker compose -p "${PROJECT_NAME}" --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" up -d mailserver

echo "[testenv] Waiting for mailserver SMTP (127.0.0.1:10025)..."
for i in $(seq 1 90); do
  if python3 -c "import smtplib; s = smtplib.SMTP('127.0.0.1', 10025, timeout=3); s.noop(); s.quit()" >/dev/null 2>&1; then
    echo "[testenv] mailserver is ready."
    break
  fi
  if [[ "$i" -eq 90 ]]; then
    echo "[testenv] ERROR: mailserver did not become ready in time." >&2
    docker compose -p "${PROJECT_NAME}" --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" logs --tail=80 mailserver >&2
    exit 1
  fi
  sleep 2
done

if [[ "${1:-}" == "--with-sidecar" ]]; then
  echo "[testenv] Building onboarding runtime image and starting provisioner + web..."
  docker build --target runtime -t lldap-onboarding:runtime "${SCRIPT_DIR}/.."
  docker compose -p "${PROJECT_NAME}" --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" --profile sidecar up -d provisioner web

  echo "[testenv] Waiting for web health endpoint (127.0.0.1:18000/healthz)..."
  for i in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:18000/healthz >/dev/null 2>&1; then
      echo "[testenv] sidecar (provisioner + web) is ready."
      break
    fi
    if [[ "$i" -eq 30 ]]; then
      echo "[testenv] ERROR: web did not become ready in time." >&2
      docker compose -p "${PROJECT_NAME}" --env-file "${ENV_FILE}" -f "${COMPOSE_FILE}" --profile sidecar logs --tail=50 provisioner web >&2
      exit 1
    fi
    sleep 1
  done
fi

echo "[testenv] Environment is up."
