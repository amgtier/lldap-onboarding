# Deployment & Operations Guide (`DEPLOY.md`)

This guide covers production deployment, daily operations, `/data` backup/restore, rollback, and disabling accounts for the **LLDAP Onboarding Sidecar** (`web` + `provisioner`).

> **Guided interactive installer**: You can run [`scripts/deploy.sh`](scripts/deploy.sh) on the production server to walk through Steps 1–4 interactively, with an explicit `[y]es / [s]kip / [q]uit` confirmation prompt before every step:
> ```bash
> curl -fsSLO https://raw.githubusercontent.com/amgtier/lldap-onboarding/main/scripts/deploy.sh
> chmod +x deploy.sh && ./deploy.sh
> ```
> Or follow the manual steps below.

> **Target production environment**
> - Architecture: `x86_64` (`linux/amd64`)
> - LLDAP: `0.6.4` (`lldap/lldap:stable`)
> - Mailserver: `docker-mailserver` `v18.1.1` (Dovecot `v2.4.1-4`, existing `ldap-forward.cf` untouched)
> - Public invite URL: `https://invite.vatroc.net/mail` (dedicated subdomain, separate from LLDAP admin UI)

---

## 1. Pre-Deployment Backup (Mandatory)

Before making any changes on the production host, back up existing state:

```bash
BACKUP_DIR="/root/backups/onboarding-predeploy-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "${BACKUP_DIR}"
chmod 700 "${BACKUP_DIR}"

# 1. Back up LLDAP data volume / directory (adjust path to your mailstack)
cp -a ~/mailstack/lldap_data "${BACKUP_DIR}/lldap_data" 2>/dev/null || true

# 2. Back up existing docker-compose and Nginx configs
cp -a ~/mailstack/docker-compose.yml "${BACKUP_DIR}/mailstack-docker-compose.yml"
cp -a /etc/nginx "${BACKUP_DIR}/nginx"
```

---

## 2. LLDAP Schema & `onboarding_bot` Setup

### 2.1 Verify `mailForward` Custom Attribute

Confirm `mailForward` exists in LLDAP as a **single-valued String** user attribute:
1. Open the LLDAP Web UI -> **Attributes** -> **User Attributes**.
2. Verify `mailForward` (`mailforward`) exists with:
   - **Type**: `String`
   - **Multiple values (`isList`)**: **No** (single string)
   - **Visible**: Yes
   - **Editable by user**: No
3. If creating it in a fresh LLDAP instance, add `mailForward` with the exact settings above (or via GraphQL `addUserAttribute(name: "mailForward", attributeType: STRING, isList: false, isVisible: true, isEditable: false)`).

### 2.2 Create the Dedicated `onboarding_bot` Account

LLDAP does not have a "create-user-only" role, so the sidecar isolates credentials inside the non-public `provisioner` container using a dedicated `lldap_admin` account.

1. Generate an **alphanumeric-only** random password (avoid `;`, `$`, `#`, quotes, and whitespace so Docker Compose / LDAP configs never truncate or expand it):
   ```bash
   python3 -c "import secrets, string; a=string.ascii_letters+string.digits; print(''.join(secrets.choice(a) for _ in range(32)))"
   ```
2. In LLDAP Web UI -> **Users** -> **Create a user**:
   - **Username (`uid`)**: `onboarding_bot`
   - **Email**: `onboarding_bot@vatroc.net`
   - **Password**: paste the generated 32-char alphanumeric password.
3. Add `onboarding_bot` to the **`lldap_admin`** group.
4. Keep `onboarding_bot` strictly for the `provisioner` service (never reuse `admin` or `bind_user`).

---

## 3. Host Setup & Configuration

### 3.1 Prepare `/data` Directory for UID `10001`

Both containers run as UID/GID `10001` with a **read-only root filesystem** and `tmpfs: [/tmp]`. Only `provisioner` mounts `/data`:

```bash
mkdir -p ./onboarding/data
chown 10001:10001 ./onboarding/data
chmod 700 ./onboarding/data
```

### 3.2 Configure `.env`

Copy `.env.example` to `.env` (never commit `.env` to git):

```bash
cp .env.example .env
chmod 600 .env
```

Inspect which Docker network `lldap` is attached to:

```bash
docker inspect lldap --format '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{println}}{{end}}'
```

Edit `.env` and set:
- `ONBOARDING_IMAGE=ghcr.io/<org>/<repo>:v0.1.0` — **always pin an explicit version tag, never `:latest`**.
- `LLDAP_DOCKER_NETWORK=<network-from-above>` (e.g. `mailstack_default`).
- `LLDAP_BOT_PASSWORD=<alphanumeric password from step 2.2>`.
- `WEB_CSRF_SECRET` — generate 64 random hex chars:
  ```bash
  python3 -c "import secrets; print(secrets.token_hex(32))"
  ```
- `PROVISIONER_INTERNAL_TOKEN` — generate a separate 64 random hex char bearer secret authenticating `web` -> `provisioner` (prevents other containers on `LLDAP_DOCKER_NETWORK` from calling `provisioner:8001` directly):
  ```bash
  python3 -c "import secrets; print(secrets.token_hex(32))"
  ```
- `EXTRA_RESERVED_USERNAMES` — add any extra usernames to block (e.g. existing `@vatroc.net` aliases in `/etc/postfix/virtual`). If using `MAILSERVER_ALIASES_FILE`, uncomment the read-only bind-mount in `docker-compose.yml` (`provisioner` fails closed at startup if `MAILSERVER_ALIASES_FILE` is set to a non-existent path).
- `LLDAP_LDAP_URL` — use `ldaps://lldap:6360` with `LLDAP_LDAP_USE_TLS=true` if LLDAP LDAPS is enabled, or `ldap://lldap:3890` with `LLDAP_LDAP_USE_TLS=false` on the trusted Docker internal network.

### 3.3 Configure Nginx (`invite.vatroc.net`)

1. Ensure DNS `A`/`AAAA` for `invite.vatroc.net` points to the server and TLS certificates exist (e.g. via Certbot).
2. Install [`nginx/invite.vatroc.net.conf`](nginx/invite.vatroc.net.conf) (keeping `limit_req_zone` in `http {}` context):
   - Uses dedicated subdomain `invite.vatroc.net` (separate from LLDAP Web UI).
   - Disables access logging (`access_log off;`) on `/mail/invite/` so tokens are never logged.
   - Keeps `error_log` at `warn` (never `debug`).
   - Enforces HTTPS + `limit_req` rate limiting and proxies `/mail/` to `http://127.0.0.1:8000`.
3. Validate and reload Nginx:
   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```

---

## 4. Deploy & Smoke Test

### 4.1 Pull and Start

```bash
docker compose pull && docker compose up -d
docker compose ps
```

Verify both `provisioner` and `web` report `healthy`, and `web` is listening only on `127.0.0.1:8000`:

```bash
curl -fsS http://127.0.0.1:8000/healthz
```

### 4.2 End-to-End Smoke Test

1. Generate a test invite:
   ```bash
   docker compose exec provisioner onboarding-cli create-invite your-personal@example.com --ttl-hours 1
   ```
2. Open the printed `https://invite.vatroc.net/mail/invite/<token>` link in a browser, register a temporary test account (e.g. `smoketest01`), and submit.
3. Verify:
   - Re-opening the same invite URL shows "Invitation Unavailable".
   - Sending an email to `smoketest01@vatroc.net` arrives at your forwarding address with no local copy created under `/var/mail/vatroc.net/smoketest01`.
   - `docker compose logs web provisioner` contains neither the test password nor the invite token.
4. Disable/delete the temporary `smoketest01` account (see Section 7).

---

## 5. Creating Invites (Web UI & Admin CLI)

### 5.1 Web UI (`https://invite.vatroc.net/create/new-email`)

Any `lldap_admin` user can open `https://invite.vatroc.net/create/new-email`, authenticate with their LLDAP admin credentials, optionally enter a pre-filled forwarding email, and generate a one-time onboarding invite link valid for **7 days (168 hours)**.

### 5.2 Admin CLI (Run Inside `provisioner`)

```bash
# Create one-time invite (email is optional; default 48h TTL)
docker compose exec provisioner onboarding-cli create-invite [user@example.com] [--ttl-hours 48]
# Example: 7-day link without pre-filled email
docker compose exec provisioner onboarding-cli create-invite --ttl-hours 168

# List invites and statuses (never prints raw tokens)
docker compose exec provisioner onboarding-cli list-invites

# Revoke an unused invite
docker compose exec provisioner onboarding-cli revoke-invite inv_xxxxxxxxxxxxxxxx

# Recover a stuck `claimed` invite after verifying in LLDAP whether the account exists:
# Case A: Account was NOT created in LLDAP -> reset invite back to `unused`
docker compose exec provisioner onboarding-cli reset-invite inv_xxxxxxxxxxxxxxxx

# Case B: Account WAS created in LLDAP -> finalize invite as `used`
docker compose exec provisioner onboarding-cli mark-used inv_xxxxxxxxxxxxxxxx <username>
```

---

## 6. Backing Up & Restoring `/data` (SQLite WAL)

Because SQLite runs in **WAL mode**, always use SQLite's online backup API (or `sqlite3 .backup`) instead of plain `cp` while `provisioner` is running.

### 6.1 Online Backup

```bash
umask 077
BACKUP_FILE="./onboarding-invites-$(date -u +%Y%m%dT%H%M%SZ).db"
docker compose exec -T provisioner python -c "
import os, shutil, sqlite3, sys
tmp = '/tmp/invites.backup.db'
try:
    src = sqlite3.connect('/data/invites.db')
    dst = sqlite3.connect(tmp)
    src.backup(dst)
    dst.close()
    src.close()
    with open(tmp, 'rb') as f:
        shutil.copyfileobj(f, sys.stdout.buffer)
finally:
    if os.path.exists(tmp):
        os.remove(tmp)
" > "${BACKUP_FILE}"
chmod 600 "${BACKUP_FILE}"
```

*(Alternatively, stop `provisioner` first with `docker compose stop provisioner`, copy `./onboarding/data/invites.db*`, then `docker compose start provisioner`.)*

### 6.2 Restore from Backup

```bash
docker compose stop web provisioner
rm -f ./onboarding/data/invites.db ./onboarding/data/invites.db-wal ./onboarding/data/invites.db-shm
cp /path/to/onboarding-invites-YYYYMMDDTHHMMSSZ.db ./onboarding/data/invites.db
chown -R 10001:10001 ./onboarding/data
chmod 700 ./onboarding/data
chmod 600 ./onboarding/data/invites.db
docker compose up -d
```

---

## 7. Disabling or Removing an Account

To immediately disable a user's forwarding and SMTP access:

1. **In LLDAP Web UI -> Users -> select `<username>`**:
   - **Option A (Disable while keeping audit history)**:
     1. Clear the `mailForward` attribute (stops Postfix `ldap-forward.cf` forwarding immediately).
     2. Reset the user's password to a random discarded value (revokes Dovecot SASL / SMTP submission and LDAP bind).
     3. **Strongly recommended**: clear or rename `email` as well so incoming mail bounces rather than falling through to local Dovecot mailbox delivery via `ldap/users.cf` once `mailForward` is removed.
   - **Option B (Permanent removal / test account cleanup)**:
     1. Click **Delete user** in LLDAP Web UI (removes user, `mailForward`, and credentials immediately).
2. Verify Postfix no longer forwards for that address:
   ```bash
   docker exec mailserver postmap -q <username>@vatroc.net ldap:/tmp/docker-mailserver/ldap-forward.cf
   ```
   *(Should return empty output and non-zero exit code.)*
3. If the username should never be re-registered via future invites, add it to `EXTRA_RESERVED_USERNAMES` in `.env` and run `docker compose up -d provisioner`.

---

## 8. Rollback

### 8.1 Roll Back to a Previous Pinned Image Version

1. Edit `.env` and set `ONBOARDING_IMAGE` back to the previous known-good version tag (e.g. `ghcr.io/<org>/<repo>:v0.1.0`).
2. Pull and restart:
   ```bash
   docker compose pull && docker compose up -d
   docker compose ps
   curl -fsS http://127.0.0.1:8000/healthz
   ```
3. Verify existing invites remain intact with `docker compose exec provisioner onboarding-cli list-invites`.

### 8.2 Full Removal / Emergency Shutoff

1. Stop and remove both sidecar containers (leaving LLDAP and `mailserver` untouched):
   ```bash
   docker compose down
   ```
2. Remove or disable `/etc/nginx/conf.d/invite.vatroc.net.conf` (or restore from `${BACKUP_DIR}/nginx`) and reload Nginx:
   ```bash
   sudo nginx -t && sudo systemctl reload nginx
   ```
3. Existing LLDAP accounts and `docker-mailserver` forwarding continue operating normally with zero impact.

---

## 9. Automated Production Upgrades via GitHub Actions (`prod` Branch)

Merging any branch or pull request into the **`prod`** branch triggers [`.github/workflows/deploy-prod.yml`](.github/workflows/deploy-prod.yml), which:
1. Runs the unit/web/deploy-script test suite.
2. Builds and pushes an immutable `linux/amd64` image tagged `ghcr.io/<owner>/<repo>:prod-<short-sha>` (never `:latest`).
3. Takes an online SQLite WAL backup on the server (`./onboarding/backups/`).
4. Updates `docker-compose.yml` and `ONBOARDING_IMAGE` in `.env`, pulls and restarts `provisioner` + `web`, verifies `http://127.0.0.1:8000/healthz`, and **automatically rolls back** to the previous image if the healthcheck fails.

### One-Time Setup (GitHub Repository Secrets)

1. Create a dedicated SSH deploy key pair on your workstation (or server) and append the public key to `~/.ssh/authorized_keys` on the production server:
   ```bash
   ssh-keygen -t ed25519 -C "github-actions-onboarding-deploy" -f ~/.ssh/onboarding_deploy_ed25519 -N ""
   ```
2. Capture your server's SSH host key (`known_hosts` entry):
   ```bash
   ssh-keyscan -H <your-server-host-or-ip>
   ```
3. In GitHub (**Settings → Secrets and variables → Actions → Repository secrets**), add:
   - `PROD_SSH_HOST`: Server hostname or IP
   - `PROD_SSH_USER`: SSH login user (e.g. `amgtier`, member of `docker` group)
   - `PROD_SSH_KEY`: Contents of private key `~/.ssh/onboarding_deploy_ed25519`
   - `PROD_SSH_KNOWN_HOSTS`: Output of `ssh-keyscan` above
   - *(Optional)* `PROD_SSH_PORT`: SSH port (defaults to `22`)
   - *(Optional)* `PROD_DEPLOY_DIR`: Server directory (defaults to `~/onboarding`)
   - *(Optional)* `PROD_NGINX_SITE_PATH`: e.g. `/etc/nginx/sites-available/invite.vatroc.net.conf` (if configured with scoped passwordless sudo for copying that file, `nginx -t`, and `systemctl reload nginx`, Nginx updates automatically too)

Once secrets are configured, merge `main` into `prod` (via PR or `git checkout prod && git merge main && git push origin prod`) to deploy automatically.

