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
