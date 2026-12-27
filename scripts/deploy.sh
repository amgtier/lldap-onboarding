#!/usr/bin/env bash
# Interactive, confirmation-gated production deployment script for LLDAP Onboarding Sidecar.
#
# Each step explains what it will do and asks for explicit confirmation ([y]es / [s]kip / [q]uit).
# Can be run either from a cloned repository or standalone (downloads pinned configs from GitHub).

set -euo pipefail

# ---------------------------------------------------------------------------
# Defaults (can be overridden via environment variables or interactive prompts)
# ---------------------------------------------------------------------------
DEFAULT_REPO="${ONBOARDING_REPO:-amgtier/lldap-onboarding}"
DEFAULT_VERSION="${ONBOARDING_VERSION:-v0.2.0}"
DEFAULT_DEPLOY_DIR="${ONBOARDING_DEPLOY_DIR:-${HOME}/onboarding}"
DEFAULT_MAILSTACK_DIR="${MAILSTACK_DIR:-${HOME}/mailstack}"
DEFAULT_MAIL_DOMAIN="${MAIL_DOMAIN:-vatroc.net}"
DEFAULT_INVITE_HOST="${INVITE_HOST:-invite.vatroc.net}"
DEFAULT_BASE_PATH="${BASE_PATH:-/mail}"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." 2>/dev/null && pwd || true)"

# Runtime state collected across steps
DEPLOY_DIR="${DEFAULT_DEPLOY_DIR}"
MAILSTACK_DIR="${DEFAULT_MAILSTACK_DIR}"
VERSION_TAG="${DEFAULT_VERSION}"
IMAGE_REF="ghcr.io/${DEFAULT_REPO}:${VERSION_TAG}"
MAIL_DOMAIN="${DEFAULT_MAIL_DOMAIN}"
INVITE_HOST="${DEFAULT_INVITE_HOST}"
BASE_PATH="${DEFAULT_BASE_PATH}"
LLDAP_NETWORK="mailstack_default"
BOT_PASSWORD=""

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
info()  { printf "\n\033[1;34m[INFO]\033[0m %s\n" "$*"; }
warn()  { printf "\033[1;33m[WARN]\033[0m %s\n" "$*"; }
ok()    { printf "\033[1;32m[ OK ]\033[0m %s\n" "$*"; }
err()   { printf "\033[1;31m[ERR ]\033[0m %s\n" "$*" >&2; }

run_privileged() {
  if [[ "${EUID}" -eq 0 ]]; then
    "$@"
  else
    sudo "$@"
  fi
}

gen_hex64() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets; print(secrets.token_hex(32))"
  else
    openssl rand -hex 32
  fi
}

gen_alnum32() {
  if command -v python3 >/dev/null 2>&1; then
    python3 -c "import secrets, string; a=string.ascii_letters+string.digits; print(''.join(secrets.choice(a) for _ in range(32)))"
  else
    LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32; echo
  fi
}

validate_image_tag() {
  local img="$1"
  if [[ -z "${img}" || "${img}" != *:* ]]; then
    return 1
  fi
  if [[ "${img}" == *:latest ]]; then
    return 1
  fi
  return 0
}

validate_alnum_password() {
  local pw="$1"
  # Spec Note 1: disallow ; $ # quotes and whitespace to avoid compose/LDAP parsing bugs
  if [[ -z "${pw}" || "${#pw}" -lt 16 ]]; then
    return 1
  fi
  if [[ "${pw}" =~ [[:space:]\;\$\#\'\"\\] ]]; then
    return 1
  fi
  return 0
}

# Prompt user before each step.
# Returns: 0 = run step, 1 = skip step (exits 0 immediately on quit).
confirm_step() {
  local step_num="$1"
  local title="$2"
  local summary="$3"

  printf "\n========================================================================\n"
  printf "Step %s: %s\n" "${step_num}" "${title}"
  printf "========================================================================\n"
  printf "%s\n\n" "${summary}"

  while true; do
    local ans=""
    if ! read -r -p "Proceed with Step ${step_num}? [y]es / [s]kip / [q]uit (default: s): " ans; then
      info "EOF received; exiting."
      exit 0
    fi
    case "${ans}" in
      y|Y|yes|YES)
        return 0
        ;;
      ""|s|S|n|N|skip|SKIP|no|NO)
        warn "Skipping Step ${step_num}."
        return 1
        ;;
      q|Q|quit|QUIT)
        info "Deployment aborted by user at Step ${step_num}."
        exit 0
        ;;
      *)
        echo "Please enter y (yes), s (skip), or q (quit)."
        ;;
    esac
  done
}

prompt_default() {
  local prompt_text="$1"
  local default_val="$2"
  local input=""
  read -r -p "${prompt_text} [${default_val}]: " input || true
  if [[ -z "${input}" ]]; then
    printf "%s" "${default_val}"
  else
    printf "%s" "${input}"
  fi
}

# ---------------------------------------------------------------------------
# Step implementations
# ---------------------------------------------------------------------------
step_1_preflight() {
  local missing=0
  for bin in docker curl nginx; do
    if command -v "${bin}" >/dev/null 2>&1; then
      ok "Found ${bin}: $(command -v "${bin}")"
    else
      err "Missing required command: ${bin}"
      missing=1
    fi
  done

  if docker compose version >/dev/null 2>&1; then
    ok "Docker Compose: $(docker compose version --short 2>/dev/null || docker compose version)"
  else
    err "docker compose plugin not found."
    missing=1
  fi

  if ! command -v python3 >/dev/null 2>&1 && ! command -v openssl >/dev/null 2>&1; then
    err "Either python3 or openssl is required for generating secrets."
    missing=1
  fi

  if [[ "${missing}" -ne 0 ]]; then
    err "Pre-flight failed. Install missing prerequisites and re-run."
    exit 1
  fi

  if docker inspect lldap >/dev/null 2>&1; then
    local detected_net
    detected_net="$(docker inspect lldap --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' | awk '{print $1}')"
    if [[ -n "${detected_net}" ]]; then
      LLDAP_NETWORK="${detected_net}"
      ok "Detected running lldap container on Docker network: ${LLDAP_NETWORK}"
    fi
  else
    warn "Container named 'lldap' not detected locally; you will be asked for LLDAP_DOCKER_NETWORK in Step 5."
  fi
}

step_2_backup() {
  MAILSTACK_DIR="$(prompt_default "Existing mailstack directory to back up" "${MAILSTACK_DIR}")"
  local backup_dir="/root/backups/onboarding-predeploy-$(date -u +%Y%m%dT%H%M%SZ)"
  info "Creating backup at ${backup_dir}..."
  run_privileged mkdir -p "${backup_dir}"
  run_privileged chmod 700 "${backup_dir}"

  if [[ -d "${MAILSTACK_DIR}" ]]; then
    run_privileged cp -a "${MAILSTACK_DIR}" "${backup_dir}/mailstack"
    ok "Backed up ${MAILSTACK_DIR} -> ${backup_dir}/mailstack"
  else
    warn "Directory ${MAILSTACK_DIR} not found; skipping mailstack copy."
  fi

  if [[ -d /etc/nginx ]]; then
    run_privileged cp -a /etc/nginx "${backup_dir}/nginx"
    ok "Backed up /etc/nginx -> ${backup_dir}/nginx"
  fi
}

step_3_lldap_bot() {
  cat <<'EOF'
Manual LLDAP checklist (performed in your LLDAP Web UI):
  1. Attributes -> User Attributes: confirm `mailForward` exists as a single-valued String (isList = No).
  2. Users -> Create a user:
       - Username: onboarding_bot
       - Email:    onboarding_bot@<your-domain>
       - Password: alphanumeric-only random string (>= 16 chars, no ; $ # quotes/spaces)
  3. Add `onboarding_bot` to the `lldap_admin` group.
EOF
  local gen_ans=""
  read -r -p "Generate a fresh 32-char alphanumeric password suggestion to paste into LLDAP now? [y/N]: " gen_ans || true
  if [[ "${gen_ans}" =~ ^[yY]$ ]]; then
    BOT_PASSWORD="$(gen_alnum32)"
    printf "\nGenerated password (copy into LLDAP Web UI, then clear terminal history if shared):\n  %s\n\n" "${BOT_PASSWORD}"
    warn "This password is held in memory for Step 5 (.env) so you won't need to re-type it."
  fi
  read -r -p "Press Enter once onboarding_bot and mailForward are ready in LLDAP..." _ || true
  ok "LLDAP checklist acknowledged."
}

step_4_fetch_and_prepare_dir() {
  DEPLOY_DIR="$(prompt_default "Target deployment directory" "${DEPLOY_DIR}")"
  VERSION_TAG="$(prompt_default "Release version tag to deploy (e.g. v0.1.0, never latest)" "${VERSION_TAG}")"
  if [[ "${VERSION_TAG}" == "latest" || -z "${VERSION_TAG}" ]]; then
    err "Refusing ':latest' or empty version tag."
    exit 1
  fi
  IMAGE_REF="ghcr.io/${DEFAULT_REPO}:${VERSION_TAG}"

  mkdir -p "${DEPLOY_DIR}/onboarding/data" "${DEPLOY_DIR}/nginx"
  run_privileged chown 10001:10001 "${DEPLOY_DIR}/onboarding/data"
  run_privileged chmod 700 "${DEPLOY_DIR}/onboarding/data"
  ok "Prepared ${DEPLOY_DIR}/onboarding/data (owner 10001:10001, mode 700)."

  if [[ -f "${REPO_ROOT}/docker-compose.yml" && -f "${REPO_ROOT}/.env.example" && -f "${REPO_ROOT}/nginx/invite.vatroc.net.conf" ]]; then
    info "Copying config files from local repository (${REPO_ROOT})..."
    cp -f "${REPO_ROOT}/docker-compose.yml" "${DEPLOY_DIR}/docker-compose.yml"
    cp -f "${REPO_ROOT}/.env.example" "${DEPLOY_DIR}/.env.example"
    cp -f "${REPO_ROOT}/nginx/invite.vatroc.net.conf" "${DEPLOY_DIR}/nginx/invite.vatroc.net.conf"
  else
    local base_url="https://raw.githubusercontent.com/${DEFAULT_REPO}/${VERSION_TAG}"
    info "Downloading config files from ${base_url}..."
    curl -fsSL -o "${DEPLOY_DIR}/docker-compose.yml" "${base_url}/docker-compose.yml"
    curl -fsSL -o "${DEPLOY_DIR}/.env.example" "${base_url}/.env.example"
    curl -fsSL -o "${DEPLOY_DIR}/nginx/invite.vatroc.net.conf" "${base_url}/nginx/invite.vatroc.net.conf"
  fi
  ok "Config files placed in ${DEPLOY_DIR}."
}

step_5_configure_env() {
  DEPLOY_DIR="$(prompt_default "Deployment directory for .env" "${DEPLOY_DIR}")"
  mkdir -p "${DEPLOY_DIR}"

  while true; do
    IMAGE_REF="$(prompt_default "Pinned ONBOARDING_IMAGE (never :latest)" "${IMAGE_REF}")"
    if validate_image_tag "${IMAGE_REF}"; then
      break
    fi
    err "Invalid image reference '${IMAGE_REF}'. Must include an explicit non-latest tag (e.g. ghcr.io/amgtier/lldap-onboarding:v0.1.0)."
  done

  MAIL_DOMAIN="$(prompt_default "Mail domain (MAIL_DOMAIN)" "${MAIL_DOMAIN}")"
  INVITE_HOST="$(prompt_default "Dedicated invite subdomain (must differ from LLDAP admin UI)" "${INVITE_HOST}")"
  BASE_PATH="$(prompt_default "URL base path (BASE_PATH)" "${BASE_PATH}")"
  BASE_PATH="/${BASE_PATH#/}"
  BASE_PATH="${BASE_PATH%/}"

  LLDAP_NETWORK="$(prompt_default "Existing Docker network attached to lldap (LLDAP_DOCKER_NETWORK)" "${LLDAP_NETWORK}")"

  local base_dn_default
  base_dn_default="dc=${MAIL_DOMAIN//./,dc=}"
  local lldap_base_dn
  lldap_base_dn="$(prompt_default "LLDAP_BASE_DN" "${base_dn_default}")"
  local lldap_users_dn
  lldap_users_dn="$(prompt_default "LLDAP_USERS_DN" "ou=people,${lldap_base_dn}")"
  local extra_reserved
  extra_reserved="$(prompt_default "EXTRA_RESERVED_USERNAMES (comma-separated existing aliases, optional)" "")"

  local use_existing_pw=""
  if [[ -n "${BOT_PASSWORD}" ]]; then
    read -r -p "Use the onboarding_bot password generated in Step 3? [Y/n]: " use_existing_pw || true
  fi
  if [[ -z "${BOT_PASSWORD}" || "${use_existing_pw}" =~ ^[nN]$ ]]; then
    while true; do
      read -r -s -p "Enter LLDAP_BOT_PASSWORD (alphanumeric >= 16 chars, no ; \$ #): " BOT_PASSWORD
      echo ""
      if validate_alnum_password "${BOT_PASSWORD}"; then
        break
      fi
      err "Password must be at least 16 chars and must not contain spaces, ';', '\$', '#', quotes, or backslashes."
    done
  fi

  local csrf_secret internal_token
  csrf_secret="$(gen_hex64)"
  internal_token="$(gen_hex64)"

  local env_file="${DEPLOY_DIR}/.env"
  if [[ -f "${env_file}" ]]; then
    local env_bak="${env_file}.bak.$(date -u +%Y%m%dT%H%M%SZ)"
    cp -p "${env_file}" "${env_bak}"
    chmod 600 "${env_bak}"
    warn "Backed up existing .env to ${env_bak}"
  fi

  (
    umask 077
    cat > "${env_file}" <<EOF
ONBOARDING_IMAGE=${IMAGE_REF}
LLDAP_DOCKER_NETWORK=${LLDAP_NETWORK}

MAIL_DOMAIN=${MAIL_DOMAIN}
INVITE_BASE_URL=https://${INVITE_HOST}${BASE_PATH}
BASE_PATH=${BASE_PATH}
ALLOWED_ORIGINS=https://${INVITE_HOST}

LLDAP_HTTP_URL=http://lldap:17170
LLDAP_LDAP_URL=ldap://lldap:3890
LLDAP_BASE_DN=${lldap_base_dn}
LLDAP_USERS_DN=${lldap_users_dn}
LLDAP_LDAP_USE_TLS=false
LLDAP_BOT_USERNAME=onboarding_bot
LLDAP_BOT_PASSWORD=${BOT_PASSWORD}
LLDAP_MAIL_FORWARD_ATTR=mailForward
LLDAP_DEFAULT_GROUPS=
EXTRA_RESERVED_USERNAMES=${extra_reserved}
MAILSERVER_ALIASES_FILE=
ALLOW_FORWARD_EMAIL_OVERRIDE=true

PROVISIONER_DB_PATH=/data/invites.db
PROVISIONER_HOST=0.0.0.0
PROVISIONER_PORT=8001
LLDAP_TIMEOUT_SECONDS=10
PROVISIONER_INTERNAL_TOKEN=${internal_token}

PROVISIONER_URL=http://provisioner:8001
PROVISIONER_TIMEOUT_SECONDS=10
WEB_HOST=0.0.0.0
WEB_PORT=8000
WEB_CSRF_SECRET=${csrf_secret}
EOF
  )
  chmod 600 "${env_file}"
  ok "Wrote ${env_file} (mode 600) with auto-generated WEB_CSRF_SECRET and PROVISIONER_INTERNAL_TOKEN."
}

step_6_dns_and_tls() {
  INVITE_HOST="$(prompt_default "Invite hostname for DNS & TLS check" "${INVITE_HOST}")"

  info "Checking DNS resolution for ${INVITE_HOST}..."
  if command -v dig >/dev/null 2>&1; then
    dig +short "${INVITE_HOST}" || true
  elif command -v getent >/dev/null 2>&1; then
    getent hosts "${INVITE_HOST}" || true
  fi

  local cert_path="/etc/letsencrypt/live/${INVITE_HOST}/fullchain.pem"
  if run_privileged test -f "${cert_path}"; then
    ok "TLS certificate already exists at ${cert_path}."
    return 0
  fi

  if ! command -v certbot >/dev/null 2>&1; then
    warn "certbot is not installed. Please obtain TLS certificates at /etc/letsencrypt/live/${INVITE_HOST}/ before Step 7."
    return 0
  fi

  local run_cb=""
  read -r -p "Run 'sudo certbot certonly --nginx -d ${INVITE_HOST}' now? [y/N]: " run_cb || true
  if [[ "${run_cb}" =~ ^[yY]$ ]]; then
    run_privileged certbot certonly --nginx -d "${INVITE_HOST}"
    ok "Issued TLS certificate for ${INVITE_HOST}."
  else
    warn "Skipped certbot. Make sure TLS certificates exist before reloading Nginx in Step 7."
  fi
}

step_7_nginx() {
  local src_conf="${DEPLOY_DIR}/nginx/invite.vatroc.net.conf"
  if [[ ! -f "${src_conf}" ]]; then
    err "Nginx template not found at ${src_conf}. Run Step 4 first."
    exit 1
  fi

  local rendered_conf
  rendered_conf="$(mktemp)"
  sed \
    -e "s|invite\.vatroc\.net|${INVITE_HOST}|g" \
    -e "s|/mail/invite/|${BASE_PATH}/invite/|g" \
    -e "s|/mail/static/style\.css|${BASE_PATH}/static/style.css|g" \
    "${src_conf}" > "${rendered_conf}"

  if [[ -d /etc/nginx/sites-available && -d /etc/nginx/sites-enabled ]]; then
    local target="/etc/nginx/sites-available/${INVITE_HOST}.conf"
    run_privileged cp "${rendered_conf}" "${target}"
    run_privileged ln -sf "${target}" "/etc/nginx/sites-enabled/${INVITE_HOST}.conf"
    ok "Installed Nginx config at ${target} (symlinked into sites-enabled)."
  elif [[ -d /etc/nginx/conf.d ]]; then
    local target="/etc/nginx/conf.d/${INVITE_HOST}.conf"
    run_privileged cp "${rendered_conf}" "${target}"
    ok "Installed Nginx config at ${target}."
  else
    rm -f "${rendered_conf}"
    err "Could not locate /etc/nginx/sites-available or /etc/nginx/conf.d."
    exit 1
  fi
  rm -f "${rendered_conf}"

  info "Testing Nginx configuration and reloading..."
  run_privileged nginx -t
  run_privileged systemctl reload nginx
  ok "Nginx validated and reloaded."
}

step_8_start_services() {
  if [[ ! -f "${DEPLOY_DIR}/docker-compose.yml" || ! -f "${DEPLOY_DIR}/.env" ]]; then
    err "Missing ${DEPLOY_DIR}/docker-compose.yml or ${DEPLOY_DIR}/.env. Complete Steps 4 and 5 first."
    exit 1
  fi

  info "Pulling pinned image and starting provisioner + web..."
  (
    cd "${DEPLOY_DIR}"
    docker compose pull
    docker compose up -d
    docker compose ps
  )

  info "Waiting for web health endpoint on http://127.0.0.1:8000/healthz..."
  for i in $(seq 1 30); do
    if curl -fsS http://127.0.0.1:8000/healthz >/dev/null 2>&1; then
      ok "Sidecar is up and healthy (http://127.0.0.1:8000/healthz -> 200 OK)."
      return 0
    fi
    sleep 1
  done

  err "web did not pass healthcheck within 30s. Check: cd ${DEPLOY_DIR} && docker compose logs"
  exit 1
}

step_9_smoke_test() {
  local test_email=""
  read -r -p "External email address for 1-hour smoke-test invite (leave empty to skip): " test_email || true
  if [[ -z "${test_email}" ]]; then
    warn "No email entered; skipping invite generation."
    return 0
  fi

  (
    cd "${DEPLOY_DIR}"
    docker compose exec provisioner onboarding-cli create-invite "${test_email}" --ttl-hours 1
  )
  cat <<'EOF'

Smoke-test checklist:
  1. Open the Invite URL above in a browser and register a temporary account (e.g. smoketest01).
  2. Reload the Invite URL -> confirm it shows "Invitation Unavailable".
  3. Send an external email to smoketest01@<domain> -> confirm forwarding works and NO local mailbox is created.
  4. Verify logs contain neither your password nor the invite token.
  5. Delete the temporary smoketest01 user in LLDAP Web UI.
EOF
}

# ---------------------------------------------------------------------------
# Main interactive flow
# ---------------------------------------------------------------------------
main() {
  cat <<EOF
========================================================================
 LLDAP Onboarding Sidecar - Interactive Production Deployment
========================================================================
Each step below will explain its actions and ask for confirmation before
making any changes. You can [y]es, [s]kip, or [q]uit at every step.
EOF

  if confirm_step 1 "Pre-flight Checks" \
    "Verify docker, docker compose, nginx, curl, and detect lldap's Docker network (read-only)."; then
    step_1_preflight
  fi

  if confirm_step 2 "Pre-deployment Backup" \
    "Copy existing mailstack directory and /etc/nginx into /root/backups/onboarding-predeploy-<timestamp>/."; then
    step_2_backup
  fi

  if confirm_step 3 "LLDAP Schema & onboarding_bot Checklist" \
    "Verify 'mailForward' (single string) and dedicated 'onboarding_bot' (lldap_admin) exist in LLDAP."; then
    step_3_lldap_bot
  fi

  if confirm_step 4 "Prepare Directory, UID 10001 Permissions & Config Files" \
    "Create ${DEPLOY_DIR}/onboarding/data (chown 10001:10001, chmod 700) and copy/download docker-compose.yml, .env.example, and Nginx config."; then
    step_4_fetch_and_prepare_dir
  fi

  if confirm_step 5 "Configure .env Secrets & Settings" \
    "Interactively generate ${DEPLOY_DIR}/.env (chmod 600) with pinned image tag (no :latest), LLDAP bot password, WEB_CSRF_SECRET, and PROVISIONER_INTERNAL_TOKEN."; then
    step_5_configure_env
  fi

  if confirm_step 6 "DNS Check & TLS Certificate (Certbot)" \
    "Check DNS for the invite subdomain and optionally issue Let's Encrypt TLS certs via certbot."; then
    step_6_dns_and_tls
  fi

  if confirm_step 7 "Install & Reload Nginx Reverse Proxy" \
    "Install invite subdomain Nginx config (HTTPS, limit_req, access_log off + error_log suppressed on /invite/), run nginx -t, and reload Nginx."; then
    step_7_nginx
  fi

  if confirm_step 8 "Pull Image & Start Sidecar Services" \
    "Run 'docker compose pull && docker compose up -d' in ${DEPLOY_DIR} and verify http://127.0.0.1:8000/healthz."; then
    step_8_start_services
  fi

  if confirm_step 9 "Post-Deploy Smoke Test Invite" \
    "Generate a 1-hour test invite via onboarding-cli inside the provisioner container."; then
    step_9_smoke_test
  fi

  ok "Interactive deployment workflow finished."
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  main "$@"
fi
