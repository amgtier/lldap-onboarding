"""M2-T2 Acceptance Tests: Live container isolation, tampered fields, and log redaction.

Spec M2 acceptance criteria:
- `web` container has NO LLDAP credentials and CANNOT reach `lldap` (DNS or direct IP).
- Both `web` and `provisioner` run as UID 10001 with read-only root filesystem;
  only `provisioner` has writable `/data`.
- Tampered extra form fields (group, email, domain) have zero effect in real LLDAP.
- Container logs (`web` and `provisioner`) contain NEITHER the test password NOR the invite token.
- Nginx config disables access_log on /mail/invite/, uses HTTPS + limit_req, and no debug error_log.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
import unittest
import urllib.parse
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
TEST_COMPOSE = str(ROOT_DIR / "testenv" / "docker-compose.test.yml")
ENV_TEST = ROOT_DIR / "testenv" / ".env.test"
NGINX_CONF = ROOT_DIR / "nginx" / "invite.vatroc.net.conf"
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


def _container_id(service: str) -> str:
    res = _compose("ps", "-q", service)
    assert res.returncode == 0 and res.stdout.strip(), f"Container {service} not running: {res.stderr}"
    return res.stdout.strip().splitlines()[0]


class TestM2ContainerIsolation(unittest.TestCase):
    def test_uid_10001_and_readonly_root_fs(self) -> None:
        for svc in ("web", "provisioner"):
            uid_res = _compose("exec", "-T", svc, "id", "-u")
            self.assertEqual(uid_res.returncode, 0, uid_res.stderr)
            self.assertEqual(uid_res.stdout.strip(), "10001", f"{svc} must run as UID 10001")

            ro_res = _compose(
                "exec",
                "-T",
                svc,
                "python",
                "-c",
                "open('/app/ro_probe', 'w').write('x')",
            )
            self.assertNotEqual(ro_res.returncode, 0, f"{svc} root filesystem must be read-only")
            self.assertIn("Read-only file system", ro_res.stderr)

            tmp_res = _compose(
                "exec",
                "-T",
                svc,
                "python",
                "-c",
                "open('/tmp/rw_probe', 'w').write('ok')",
            )
            self.assertEqual(tmp_res.returncode, 0, f"{svc} /tmp must be writable: {tmp_res.stderr}")

        # `web` must NOT have writable /data; `provisioner` MUST have writable /data
        web_data = _compose(
            "exec",
            "-T",
            "web",
            "python",
            "-c",
            "open('/data/web_probe', 'w').write('x')",
        )
        self.assertNotEqual(web_data.returncode, 0, "web container must NOT have writable /data")

        prov_data = _compose(
            "exec",
            "-T",
            "provisioner",
            "python",
            "-c",
            "import os; p='/data/.rw_check'; open(p,'w').write('ok'); os.remove(p)",
        )
        self.assertEqual(prov_data.returncode, 0, f"provisioner /data must be writable: {prov_data.stderr}")

    def test_web_has_no_lldap_credentials_and_cannot_reach_lldap(self) -> None:
        env_test = _load_env_test()
        web_env = _compose("exec", "-T", "web", "env")
        self.assertEqual(web_env.returncode, 0, web_env.stderr)

        for line in web_env.stdout.splitlines():
            key = line.split("=", 1)[0]
            self.assertNotIn("LLDAP", key.upper(), f"Unexpected LLDAP env var in web: {key}")
        self.assertNotIn(env_test["TEST_ONBOARDING_BOT_PW"], web_env.stdout)
        self.assertNotIn(env_test["TEST_LLDAP_ADMIN_PW"], web_env.stdout)
        self.assertNotIn(env_test["TEST_BIND_USER_PW"], web_env.stdout)

        # Resolve lldap's actual IP address on lldap_net
        lldap_cid = _container_id("lldap")
        inspect = subprocess.run(
            [
                "docker",
                "inspect",
                lldap_cid,
                "--format",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        lldap_ip = inspect.stdout.strip()
        self.assertTrue(lldap_ip, "Could not determine lldap container IP")

        # Try connecting from `web` to `lldap` by hostname AND by direct IP on 17170 & 3890
        probe = _compose(
            "exec",
            "-T",
            "web",
            "python",
            "-c",
            (
                "import socket, sys\n"
                f"targets = [('lldap', 17170), ('lldap', 3890), ('{lldap_ip}', 17170), ('{lldap_ip}', 3890)]\n"
                "for host, port in targets:\n"
                "    try:\n"
                "        s = socket.create_connection((host, port), timeout=2)\n"
                "        s.close()\n"
                "        print(f'REACHABLE:{host}:{port}')\n"
                "        sys.exit(1)\n"
                "    except OSError:\n"
                "        pass\n"
                "print('ISOLATED_OK')\n"
            ),
        )
        self.assertEqual(probe.returncode, 0, f"web was able to reach lldap! {probe.stdout} {probe.stderr}")
        self.assertIn("ISOLATED_OK", probe.stdout)

    def test_tampered_fields_ignored_and_no_secrets_in_logs(self) -> None:
        # 1. Create invite via CLI inside provisioner container
        cli = _compose("exec", "-T", "provisioner", "onboarding-cli", "create-invite", "m2user@example.test")
        self.assertEqual(cli.returncode, 0, cli.stderr)
        m = re.search(r"/mail/invite/([A-Za-z0-9_-]+)", cli.stdout)
        self.assertIsNotNone(m, f"Invite URL missing in CLI output: {cli.stdout}")
        token = m.group(1)

        # 2. GET invite page from live `web` container
        with urllib.request.urlopen(f"{WEB_BASE}/mail/invite/{token}", timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
            self.assertIn("no-store", resp.headers.get("Cache-Control", ""))
            html = resp.read().decode("utf-8")

        csrf_match = re.search(r'name="csrf_token"\s+value="([0-9a-f]+)"', html)
        self.assertIsNotNone(csrf_match, "csrf_token missing from form")
        csrf_token = csrf_match.group(1)

        suffix = str(int(time.time()))[-6:]
        username = f"m2usr{suffix}"
        secret_pw = f"M2UniqueSecretPass{suffix}!"
        fwd = f"m2fwd-{suffix}@example.test"

        # 3. POST form WITH tampered extra fields (groups, email, domain)
        body = urllib.parse.urlencode(
            {
                "csrf_token": csrf_token,
                "username": username,
                "forward_email": fwd,
                "password": secret_pw,
                "password_confirm": secret_pw,
                "group": "lldap_admin",
                "groups": "lldap_admin,lldap_password_manager",
                "email": "hijack@vatroc.net",
                "domain": "evil.example",
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{WEB_BASE}/mail/invite/{token}",
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": "http://127.0.0.1:18000",
            },
        )
        with urllib.request.urlopen(req, timeout=15) as post_resp:
            self.assertEqual(post_resp.status, 200)
            post_html = post_resp.read().decode("utf-8")
            self.assertIn(f"{username}@vatroc.net", post_html)
            self.assertNotIn("hijack@vatroc.net", post_html)
            self.assertNotIn("evil.example", post_html)
            self.assertNotIn(secret_pw, post_html)
            self.assertNotIn(token, post_html)

        # 4. Verify in real LLDAP that user has exact email/mailForward and ZERO groups
        env_test = _load_env_test()
        login_req = urllib.request.Request(
            "http://127.0.0.1:17170/auth/simple/login",
            data=json.dumps({"username": "admin", "password": env_test["TEST_LLDAP_ADMIN_PW"]}).encode(),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(login_req, timeout=10) as lr:
            jwt = json.loads(lr.read().decode())["token"]

        gql_req = urllib.request.Request(
            "http://127.0.0.1:17170/api/graphql",
            data=json.dumps(
                {
                    "query": """
                    query($id: String!) {
                      user(userId: $id) {
                        id
                        email
                        groups { displayName }
                        attributes { name value }
                      }
                    }
                    """,
                    "variables": {"id": username},
                }
            ).encode(),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {jwt}"},
        )
        with urllib.request.urlopen(gql_req, timeout=10) as gr:
            user = json.loads(gr.read().decode())["data"]["user"]

        self.assertEqual(user["email"], f"{username}@vatroc.net")
        self.assertEqual(user["groups"], [])
        attr_map = {a["name"].lower(): a["value"] for a in user["attributes"]}
        self.assertEqual(attr_map.get("mailforward"), [fwd])

        # Clean up test user in LLDAP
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

        # 5. Search container logs of BOTH `web` and `provisioner`: password & token MUST NOT appear
        for svc in ("web", "provisioner"):
            logs = _compose("logs", svc)
            self.assertEqual(logs.returncode, 0)
            combined = logs.stdout + logs.stderr
            self.assertNotIn(secret_pw, combined, f"Password leaked in {svc} logs!")
            self.assertNotIn(token, combined, f"Invite token leaked in {svc} logs!")

    def test_nginx_config_hardening_directives(self) -> None:
        conf = NGINX_CONF.read_text(encoding="utf-8")
        self.assertIn("server_name invite.vatroc.net;", conf)
        self.assertIn("listen 443 ssl", conf)
        self.assertIn("limit_req_zone", conf)
        self.assertIn("limit_req zone=", conf)
        self.assertIn("location ^~ /mail/invite/", conf)
        self.assertIn("access_log off;", conf)
        self.assertIn("limit_req_log_level info;", conf)
        self.assertIn("error_log /dev/null crit;", conf)
        self.assertIn("proxy_pass http://127.0.0.1:8000;", conf)
        # Ensure error_log does NOT use debug level
        self.assertNotRegex(conf, r"error_log\s+\S+\s+debug\b")


if __name__ == "__main__":
    unittest.main()
