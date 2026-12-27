"""M3-T2 Acceptance Tests: End-to-end LDAP bind, forward-only delivery, and SMTP sending.

Spec M3 acceptance criteria:
- Newly onboarded user can LDAP bind with the password set during onboarding.
- Email sent to `{username}@vatroc.net` arrives in Mailpit at `forward_email`.
- ZERO local mailbox copy is retained on `mailserver` (`/var/mail/vatroc.net/{username}`).
- SMTP sending complies with Section 0 #5 (YES: new user can authenticate on port 587
  and send as `{username}@vatroc.net`; SPOOF_PROTECTION blocks sending as another user).
"""

from __future__ import annotations

import json
import os
import re
import smtplib
import ssl
import subprocess
import time
import unittest
import urllib.parse
import urllib.request
from email.message import EmailMessage
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TEST_COMPOSE = str(ROOT_DIR / "testenv" / "docker-compose.test.yml")
ENV_TEST = ROOT_DIR / "testenv" / ".env.test"
COMPOSE_PROJECT = os.environ.get("TEST_COMPOSE_PROJECT", "onboarding-test")
WEB_BASE = os.environ.get("TEST_WEB_BASE", "http://127.0.0.1:18000")
MAILPIT_API = os.environ.get("TEST_MAILPIT_API", "http://127.0.0.1:18025/api/v1")
SMTP_HOST = os.environ.get("TEST_SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.environ.get("TEST_SMTP_PORT", "10025"))
SUBMISSION_PORT = int(os.environ.get("TEST_SUBMISSION_PORT", "10587"))


def _load_env_test() -> dict[str, str]:
    env: dict[str, str] = {}
    for line in ENV_TEST.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def _compose(*args: str) -> subprocess.CompletedProcess[str]:
    cmd = [
        "docker",
        "compose",
        "-p",
        COMPOSE_PROJECT,
        "--env-file",
        str(ENV_TEST),
        "-f",
        TEST_COMPOSE,
        "--profile",
        "sidecar",
        *args,
    ]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def _fetch_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _poll_mailpit_by_subject(marker: str, timeout_s: int = 30) -> dict | None:
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        data = _fetch_json(f"{MAILPIT_API}/messages?limit=50")
        for item in data.get("messages", []):
            if marker in item.get("Subject", ""):
                return _fetch_json(f"{MAILPIT_API}/message/{item['ID']}")
        time.sleep(1)
    return None


def _delete_lldap_user(username: str) -> None:
    env_test = _load_env_test()
    login_req = urllib.request.Request(
        "http://127.0.0.1:17170/auth/simple/login",
        data=json.dumps({"username": "admin", "password": env_test["TEST_LLDAP_ADMIN_PW"]}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(login_req, timeout=10) as lr:
        jwt = json.loads(lr.read().decode())["token"]
    del_req = urllib.request.Request(
        "http://127.0.0.1:17170/api/graphql",
        data=json.dumps(
            {
                "query": "mutation($id: String!) { deleteUser(userId: $id) { ok } }",
                "variables": {"id": username},
            }
        ).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {jwt}"},
    )
    urllib.request.urlopen(del_req, timeout=10).read()


class TestM3EndToEndMailAndLdap(unittest.TestCase):
    def test_full_e2e_ldap_bind_forwarding_no_local_copy_and_smtp_send(self) -> None:
        suffix = str(int(time.time()))[-6:]
        username = f"m3e2e{suffix}"
        email_addr = f"{username}@vatroc.net"
        forward_to = f"m3e2e-fwd-{suffix}@example.test"
        password = f"M3E2EStrongPass{suffix}!"

        try:
            # --- 1. Onboard user via CLI + Web form ---
            cli = _compose("exec", "-T", "provisioner", "onboarding-cli", "create-invite", forward_to)
            self.assertEqual(cli.returncode, 0, cli.stderr)
            tok_match = re.search(r"/mail/invite/([A-Za-z0-9_-]+)", cli.stdout)
            self.assertIsNotNone(tok_match)
            token = tok_match.group(1)

            with urllib.request.urlopen(f"{WEB_BASE}/mail/invite/{token}", timeout=10) as resp:
                html = resp.read().decode("utf-8")
            csrf = re.search(r'name="csrf_token"\s+value="([0-9a-f]+)"', html).group(1)

            post_req = urllib.request.Request(
                f"{WEB_BASE}/mail/invite/{token}",
                data=urllib.parse.urlencode(
                    {
                        "csrf_token": csrf,
                        "username": username,
                        "forward_email": forward_to,
                        "password": password,
                        "password_confirm": password,
                    }
                ).encode("utf-8"),
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "http://127.0.0.1:18000",
                },
            )
            with urllib.request.urlopen(post_req, timeout=15) as post_resp:
                self.assertEqual(post_resp.status, 200)

            # --- 2. Verify LDAP bind succeeds with set password and fails with wrong password ---
            ldap_bind_script = (
                "import os, sys, ldap3\n"
                "srv = ldap3.Server('ldap://lldap:3890', connect_timeout=5)\n"
                "dn = f\"uid={os.environ['CHECK_USER']},ou=people,dc=vatroc,dc=net\"\n"
                "c_ok = ldap3.Connection(srv, user=dn, password=os.environ['CHECK_PW'], receive_timeout=5)\n"
                "ok = c_ok.bind()\n"
                "if ok: c_ok.unbind()\n"
                "c_bad = ldap3.Connection(srv, user=dn, password='WrongPassword123456!', receive_timeout=5)\n"
                "bad = c_bad.bind()\n"
                "if bad: c_bad.unbind()\n"
                "print(f'ok={ok} bad={bad}')\n"
                "sys.exit(0 if (ok and not bad) else 1)\n"
            )
            bind_res = _compose(
                "exec",
                "-T",
                "-e",
                f"CHECK_USER={username}",
                "-e",
                f"CHECK_PW={password}",
                "provisioner",
                "python",
                "-c",
                ldap_bind_script,
            )
            self.assertEqual(bind_res.returncode, 0, f"LDAP bind check failed: {bind_res.stdout} {bind_res.stderr}")

            # --- 3. Send inbound mail to new @vatroc.net address -> forwarded to Mailpit, NO local copy ---
            inbound_marker = f"m3-inbound-{suffix}"
            in_msg = EmailMessage()
            in_msg["From"] = "outside@external.test"
            in_msg["To"] = email_addr
            in_msg["Subject"] = f"M3 Inbound {inbound_marker}"
            in_msg.set_content(f"Inbound forwarding verification {inbound_marker}\n")

            with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
                smtp.send_message(in_msg)

            forwarded = _poll_mailpit_by_subject(inbound_marker, timeout_s=30)
            self.assertIsNotNone(forwarded, f"Forwarded message {inbound_marker} not found in Mailpit")
            bcc_addrs = [a.get("Address", "").lower() for a in forwarded.get("Bcc", [])]
            self.assertIn(forward_to.lower(), bcc_addrs)
            self.assertIn(inbound_marker, forwarded.get("Text", ""))

            # Confirm NO local mailbox copy was created on mailserver
            maildir_check = _compose(
                "exec",
                "-T",
                "mailserver",
                "sh",
                "-c",
                f"if [ -d /var/mail/vatroc.net/{username} ]; then "
                f"find /var/mail/vatroc.net/{username} -type f; fi",
            )
            self.assertEqual(maildir_check.returncode, 0, maildir_check.stderr)
            self.assertEqual(
                maildir_check.stdout.strip(),
                "",
                f"Unexpected local mailbox files retained: {maildir_check.stdout}",
            )

            # --- 4. SMTP sending (Section 0 #5 = YES): send as own @vatroc.net via port 587 ---
            outbound_marker = f"m3-outbound-{suffix}"
            outbound_rcpt = f"recipient-{suffix}@external.test"
            out_msg = EmailMessage()
            out_msg["From"] = email_addr
            out_msg["To"] = outbound_rcpt
            out_msg["Subject"] = f"M3 Outbound {outbound_marker}"
            out_msg.set_content(f"Authenticated SMTP send verification {outbound_marker}\n")

            # Snakeoil TLS cert in local test env
            tls_ctx = ssl.create_default_context()
            tls_ctx.check_hostname = False
            tls_ctx.verify_mode = ssl.CERT_NONE

            with smtplib.SMTP(SMTP_HOST, SUBMISSION_PORT, timeout=15) as sub:
                sub.ehlo("testclient.local")
                sub.starttls(context=tls_ctx)
                sub.ehlo("testclient.local")
                sub.login(email_addr, password)
                sub.send_message(out_msg)

                # Verify SPOOF_PROTECTION=1 rejects sending as a different @vatroc.net user
                spoof_msg = EmailMessage()
                spoof_msg["From"] = "m0forward@vatroc.net"
                spoof_msg["To"] = outbound_rcpt
                spoof_msg["Subject"] = "Spoof Attempt"
                spoof_msg.set_content("Should be rejected\n")
                with self.assertRaises(smtplib.SMTPException):
                    sub.send_message(spoof_msg)

            sent = _poll_mailpit_by_subject(outbound_marker, timeout_s=30)
            self.assertIsNotNone(sent, f"Outbound SMTP message {outbound_marker} not found in Mailpit")
            self.assertEqual(sent.get("From", {}).get("Address", "").lower(), email_addr.lower())
            to_addrs = [a.get("Address", "").lower() for a in sent.get("To", [])]
            self.assertIn(outbound_rcpt.lower(), to_addrs)
        finally:
            _delete_lldap_user(username)


if __name__ == "__main__":
    unittest.main()
