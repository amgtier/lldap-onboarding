# Audit Log

All commands executed during development and verification are recorded here with timestamps, task IDs, exit codes, and key outcomes. Passwords and tokens are strictly redacted (`***`).

| Timestamp (UTC+8) | Task ID | Command | Exit Code | Key Result / Rollback (if host-level) |
| --- | --- | --- | --- | --- |
| 2026-12-28T05:51:45+08:00 | Setup | `git init -b main` | 0 | Initialized empty git repository on `main` (workspace only). |
| 2026-12-28T05:52:00+08:00 | Setup | `open -a Docker` | 0 | Launched Docker Desktop on host (`20.10.12 amd64`). **Host rollback**: `osascript -e 'quit app "Docker"'` or quit Docker Desktop from menu bar. |
| 2026-12-28T05:59:12+08:00 | M0-T1 | `./testenv/up.sh` | 0 | Started real `lldap:v0.6.4`, `docker-mailserver:18.1.1`, and `mailpit:v1.21` on isolated test network with localhost-only ports. |
| 2026-12-28T05:59:30+08:00 | M0-T1 | `python3 -m unittest tests/test_m0_environment.py -v` | 1 | TDD baseline: `test_versions_and_mailserver_config` passed; schema/forwarding tests fail as expected before M0-T2 bootstrap. |
| 2026-12-28T06:01:35+08:00 | M0-T2 | `./testenv/up.sh` (with `bootstrap_lldap.py`) | 0 | Bootstrapped LLDAP `mailforward` single-string attribute, `bind_user` (`lldap_strict_readonly`), `onboarding_bot` (`lldap_admin`), and `m0forward` test user. |
| 2026-12-28T06:02:20+08:00 | M0-T2 | `python3 -m unittest tests/test_m0_environment.py -v` | 0 | All 3 M0 acceptance tests passed: mail to `m0forward@vatroc.net` forwarded via SRS to Mailpit (`m0-external@example.test`), zero local files under `/var/mail`. |
| 2026-12-28T06:04:10+08:00 | M1-T1 | `docker build --target test -t lldap-onboarding:test . && docker run --rm --read-only --tmpfs /tmp lldap-onboarding:test pytest tests/test_m1_db.py -v` | 0 | 4/4 M1-T1 DB tests passed (WAL mode, SHA-256 token hash only, state transitions, admin claimed recovery, 20 concurrent claims -> 1 winner) in read-only UID 10001 container. |
| 2026-12-28T06:08:32+08:00 | M1-T2 | `docker build --target test -t lldap-onboarding:test . && docker run --rm --read-only --tmpfs /tmp --network onboarding-test_lldap_net --env-file testenv/.env.test lldap-onboarding:test pytest -o cache_dir=/tmp/.pytest_cache tests/test_m1_db.py tests/test_m1_provisioner.py -v` | 0 | 66/66 M1-T1+M1-T2 tests passed against live `lldap:v0.6.4` (validation, reserved words, alias file, injection blocking, real LDAP Password Modify + bind, 20 concurrent redeems -> 1 account, existing user untouched, rollback on password failure, 422 redaction). |
