"""M0 Acceptance Tests: Reproduce existing LLDAP + docker-mailserver + Mailpit environment.

Spec M0 acceptance criteria:
- Real lldap (0.6.4), real docker-mailserver (v18.1.1), and Mailpit running.
- LLDAP schema (mailForward single string), bind_user, onboarding_bot, and a manual
  forwarding account are configured.
- Sending email to the manually created forwarding account delivers to Mailpit
  at the forward address, with NO local mailbox copy retained on mailserver.
"""

from __future__ import annotations

import json
import os
import smtplib
import subprocess
import time
import unittest
import urllib.request
from email.message import EmailMessage


TEST_COMPOSE_FILE = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "testenv",
    "docker-compose.test.yml",
)
COMPOSE_PROJECT = os.environ.get("TEST_COMPOSE_PROJECT", "onboarding-test")
MAILPIT_API = os.environ.get("TEST_MAILPIT_API", "http://127.0.0.1:18025/api/v1")
SMTP_HOST = os.environ.get("TEST_SMTP_HOST", "127.0.0.1")
SMTP_PORT = int(os.environ.get("TEST_SMTP_PORT", "10025"))
LLDAP_HTTP = os.environ.get("TEST_LLDAP_HTTP", "http://127.0.0.1:17170")

M0_TEST_USER = "m0forward"
M0_TEST_EMAIL = f"{M0_TEST_USER}@vatroc.net"
M0_FORWARD_TO = "m0-external@example.test"


def docker_compose_exec(service: str, *args: str) -> subprocess.CompletedProcess[str]:
    cmd = [
        "docker",
        "compose",
        "-p",
        COMPOSE_PROJECT,
        "-f",
        TEST_COMPOSE_FILE,
        "exec",
        "-T",
        service,
        *args,
    ]
    return subprocess.run(cmd, capture_output=True, text=True, check=False)


def fetch_json(url: str) -> dict:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


class TestM0Environment(unittest.TestCase):
    def test_versions_and_mailserver_config(self) -> None:
        lldap_ver = docker_compose_exec("lldap", "/app/lldap", "--version")
        self.assertEqual(lldap_ver.returncode, 0, lldap_ver.stderr)
        self.assertIn("0.6.4", lldap_ver.stdout)

        postconf = docker_compose_exec(
            "mailserver",
            "postconf",
            "virtual_alias_maps",
            "relayhost",
        )
        self.assertEqual(postconf.returncode, 0, postconf.stderr)
        self.assertIn("ldap:/tmp/docker-mailserver/ldap-forward.cf", postconf.stdout)
        self.assertIn("mailpit", postconf.stdout)
        self.assertIn("1025", postconf.stdout)

    def test_lldap_graphql_reachable_and_schema_present(self) -> None:
        with urllib.request.urlopen(f"{LLDAP_HTTP}/health", timeout=10) as resp:
            self.assertEqual(resp.status, 200)

        # Verify Postfix LDAP lookup via mailserver resolves mailForward for manual user
        postmap = docker_compose_exec(
            "mailserver",
            "postmap",
            "-q",
            M0_TEST_EMAIL,
            "ldap:/tmp/docker-mailserver/ldap-forward.cf",
        )
        self.assertEqual(postmap.returncode, 0, f"postmap failed: {postmap.stderr}")
        self.assertEqual(postmap.stdout.strip(), M0_FORWARD_TO)

    def test_manual_forwarding_delivers_to_mailpit_without_local_copy(self) -> None:
        marker = f"m0-forward-test-{int(time.time())}"
        msg = EmailMessage()
        msg["From"] = "sender@external.test"
        msg["To"] = M0_TEST_EMAIL
        msg["Subject"] = f"M0 Forward Test {marker}"
        msg.set_content(f"Testing forward-only delivery without local copy: {marker}\n")

        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as smtp:
            smtp.send_message(msg)

        # Poll Mailpit for forwarded message
        found_msg = None
        deadline = time.time() + 30
        while time.time() < deadline:
            data = fetch_json(f"{MAILPIT_API}/messages?limit=50")
            for item in data.get("messages", []):
                if marker in item.get("Subject", ""):
                    found_msg = item
                    break
            if found_msg is not None:
                break
            time.sleep(1)

        self.assertIsNotNone(found_msg, f"Message with marker {marker} not received in Mailpit")
        to_addresses = [addr.get("Address", "").lower() for addr in found_msg.get("To", [])]
        # Note: To header retains original header or envelope recipient; check full message / envelope
        detail = fetch_json(f"{MAILPIT_API}/message/{found_msg['ID']}")
        envelope_recipients = [
            addr.get("Address", "").lower() for addr in detail.get("To", [])
        ]
        # Mailpit stores actual SMTP RCPT TO in BCC or To or Envelope; check /raw or ReturnPath/To
        # Better: check Mailpit's message summary or search by recipient
        search = fetch_json(f"{MAILPIT_API}/search?query=to:{M0_FORWARD_TO}")
        matched_ids = {m["ID"] for m in search.get("messages", [])}
        self.assertIn(
            found_msg["ID"],
            matched_ids,
            f"Expected forwarded message {found_msg['ID']} to be delivered to {M0_FORWARD_TO}; "
            f"to={to_addresses} detail_to={envelope_recipients}",
        )

        # Confirm NO local mailbox copy was created on mailserver
        check_maildir = docker_compose_exec(
            "mailserver",
            "sh",
            "-c",
            f"if [ -d /var/mail/vatroc.net/{M0_TEST_USER} ]; then "
            f"find /var/mail/vatroc.net/{M0_TEST_USER} -type f; fi",
        )
        self.assertEqual(check_maildir.returncode, 0, check_maildir.stderr)
        self.assertEqual(
            check_maildir.stdout.strip(),
            "",
            f"Local mailbox files unexpectedly retained on mailserver: {check_maildir.stdout}",
        )


if __name__ == "__main__":
    unittest.main()
