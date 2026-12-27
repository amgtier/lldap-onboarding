"""M3-T1 Acceptance Tests: End-to-end invite creation and web registration flow.

Verifies:
- Admin CLI inside `provisioner` creates a one-time invite link.
- User opens invite page on `web`, changes `forward_email` to a different external
  address (per Section 0 #6), and submits registration.
- Token transitions to `used` in `list-invites` and cannot be reused.
- Neither password nor token appears in `web` or `provisioner` logs.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TEST_COMPOSE = str(ROOT_DIR / "testenv" / "docker-compose.test.yml")
ENV_TEST = ROOT_DIR / "testenv" / ".env.test"
COMPOSE_PROJECT = os.environ.get("TEST_COMPOSE_PROJECT", "onboarding-test")
WEB_BASE = os.environ.get("TEST_WEB_BASE", "http://127.0.0.1:18000")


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


class TestM3RegistrationFlow(unittest.TestCase):
    def test_cli_invite_and_web_registration_with_override_forward_email(self) -> None:
        suffix = str(int(time.time()))[-6:]
        invited_email = f"invited-{suffix}@example.test"
        chosen_forward = f"custom-fwd-{suffix}@example.test"
        username = f"m3reg{suffix}"
        password = f"M3RegSecretPass{suffix}!"

        try:
            # 1. Create invite via CLI
            cli = _compose("exec", "-T", "provisioner", "onboarding-cli", "create-invite", invited_email)
            self.assertEqual(cli.returncode, 0, cli.stderr)
            tok_match = re.search(r"/mail/invite/([A-Za-z0-9_-]+)", cli.stdout)
            id_match = re.search(r"(inv_[0-9a-f]+)", cli.stdout)
            self.assertIsNotNone(tok_match)
            self.assertIsNotNone(id_match)
            token = tok_match.group(1)
            invite_id = id_match.group(1)

            # 2. Load invite form — pre-filled with invited_email
            with urllib.request.urlopen(f"{WEB_BASE}/mail/invite/{token}", timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                html = resp.read().decode("utf-8")
            self.assertIn(invited_email, html)
            csrf_match = re.search(r'name="csrf_token"\s+value="([0-9a-f]+)"', html)
            self.assertIsNotNone(csrf_match)
            csrf = csrf_match.group(1)

            # 3. Submit with overridden forward_email (Section 0 #6)
            payload = urllib.parse.urlencode(
                {
                    "csrf_token": csrf,
                    "username": username,
                    "forward_email": chosen_forward,
                    "password": password,
                    "password_confirm": password,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{WEB_BASE}/mail/invite/{token}",
                data=payload,
                method="POST",
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": "http://127.0.0.1:18000",
                },
            )
            with urllib.request.urlopen(req, timeout=15) as post_resp:
                self.assertEqual(post_resp.status, 200)
                body = post_resp.read().decode("utf-8")
            self.assertIn(f"{username}@vatroc.net", body)
            self.assertIn(chosen_forward, body)

            # 4. Reusing the same invite link fails (400)
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"{WEB_BASE}/mail/invite/{token}", timeout=10)
            self.assertEqual(ctx.exception.code, 400)

            # 5. list-invites shows status=used and username, never raw token
            listed = _compose("exec", "-T", "provisioner", "onboarding-cli", "list-invites")
            self.assertEqual(listed.returncode, 0, listed.stderr)
            self.assertIn(invite_id, listed.stdout)
            self.assertIn("used", listed.stdout)
            self.assertIn(username, listed.stdout)
            self.assertNotIn(token, listed.stdout)

            # 6. Logs must never contain password or token
            for svc in ("web", "provisioner"):
                logs = _compose("logs", svc)
                combined = logs.stdout + logs.stderr
                self.assertNotIn(password, combined)
                self.assertNotIn(token, combined)
        finally:
            _delete_lldap_user(username)


if __name__ == "__main__":
    unittest.main()
