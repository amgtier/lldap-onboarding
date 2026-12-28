"""M4 Acceptance Tests: GHCR workflow, DEPLOY.md completeness, and clean deploy/rollback."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
import unittest
import urllib.request
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
WORKFLOW_FILE = ROOT_DIR / ".github" / "workflows" / "publish-ghcr.yml"
DEPLOY_WORKFLOW_FILE = ROOT_DIR / ".github" / "workflows" / "deploy-prod.yml"
COMPOSE_PROD = ROOT_DIR / "docker-compose.yml"
DEPLOY_MD = ROOT_DIR / "DEPLOY.md"
ENV_TEST = ROOT_DIR / "testenv" / ".env.test"


class TestM4Packaging(unittest.TestCase):
    def test_ghcr_workflow_uses_version_tags_only_and_linux_amd64(self) -> None:
        self.assertTrue(WORKFLOW_FILE.is_file(), "Missing .github/workflows/publish-ghcr.yml")
        content = WORKFLOW_FILE.read_text(encoding="utf-8")

        self.assertIn("ghcr.io", content)
        self.assertIn("v*.*.*", content)
        self.assertIn("linux/amd64", content)
        self.assertIn("target: runtime", content)
        self.assertIn("latest=false", content)
        self.assertNotRegex(content, r":latest\b")
        self.assertNotIn("latest=true", content)

        # Production compose must also never reference :latest in non-comment config
        compose_non_comments = "\n".join(
            line for line in COMPOSE_PROD.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        self.assertNotRegex(compose_non_comments, r":latest\b")

    def test_prod_auto_deploy_workflow_hardening(self) -> None:
        self.assertTrue(DEPLOY_WORKFLOW_FILE.is_file(), "Missing .github/workflows/deploy-prod.yml")
        content = DEPLOY_WORKFLOW_FILE.read_text(encoding="utf-8")
        self.assertIn("branches:\n      - prod", content)
        self.assertIn("linux/amd64", content)
        self.assertIn("target: runtime", content)
        self.assertIn("prod-${SHORT_SHA}", content)
        self.assertIn("StrictHostKeyChecking=yes", content)
        self.assertIn("rollback()", content)
        self.assertNotIn("docker compose cp", content)
        self.assertIn("shutil.copyfileobj", content)
        self.assertIn("run_deploy </dev/null", content)
        self.assertNotRegex(content, r":latest\b")

    def test_deploy_doc_covers_all_required_sections(self) -> None:
        self.assertTrue(DEPLOY_MD.is_file(), "Missing DEPLOY.md")
        doc = DEPLOY_MD.read_text(encoding="utf-8")
        required_markers = [
            "mailForward",
            "onboarding_bot",
            "chown 10001:10001 ./onboarding/data",
            "docker compose pull",
            "docker compose up -d",
            "sqlite3",
            "backup",
            "rollback",
            "disable",
            "reset-invite",
            "mark-used",
        ]
        for marker in required_markers:
            self.assertIn(marker.lower(), doc.lower(), f"DEPLOY.md missing required section/detail: {marker}")

    def test_clean_deploy_and_rollback_with_pinned_tags(self) -> None:
        self.assertTrue(DEPLOY_MD.is_file(), "Missing DEPLOY.md")
        self.assertTrue(ENV_TEST.is_file(), "Test environment must be running (./testenv/up.sh)")

        env_test = {}
        for line in ENV_TEST.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env_test[k.strip()] = v.strip()

        # Build two pinned local version tags (never :latest) to test deploy + upgrade + rollback
        for tag in ("lldap-onboarding:v0.1.0", "lldap-onboarding:v0.1.1"):
            build = subprocess.run(
                ["docker", "build", "--target", "runtime", "-t", tag, str(ROOT_DIR)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, build.stderr)

        project = "onboarding-clean-deploy"
        tmp = ROOT_DIR / "testenv" / ".runtime" / f"clean-deploy-{int(time.time())}"
        data_dir = tmp / "onboarding" / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        # Match DEPLOY.md permission setup for UID 10001 (writable by 10001 inside container)
        os.chmod(data_dir, 0o777)

        try:
            # Copy production docker-compose.yml into clean dir and bind test port 18088 (avoiding prod 8000)
            compose_content = COMPOSE_PROD.read_text(encoding="utf-8").replace(
                "127.0.0.1:8000:8000", "127.0.0.1:18088:8000"
            )
            compose_path = tmp / "docker-compose.yml"
            compose_path.write_text(compose_content, encoding="utf-8")

            env_path = tmp / ".env"

            def write_env(image_tag: str) -> None:
                env_path.write_text(
                    "\n".join(
                        [
                            f"ONBOARDING_IMAGE={image_tag}",
                            "LLDAP_DOCKER_NETWORK=onboarding-test_lldap_net",
                            "MAIL_DOMAIN=vatroc.net",
                            "INVITE_BASE_URL=https://invite.vatroc.net/mail",
                            "BASE_PATH=/mail",
                            "ALLOWED_ORIGINS=https://invite.vatroc.net",
                            "LLDAP_HTTP_URL=http://lldap:17170",
                            "LLDAP_LDAP_URL=ldap://lldap:3890",
                            "LLDAP_BASE_DN=dc=vatroc,dc=net",
                            "LLDAP_USERS_DN=ou=people,dc=vatroc,dc=net",
                            "LLDAP_LDAP_USE_TLS=false",
                            "LLDAP_BOT_USERNAME=onboarding_bot",
                            f"LLDAP_BOT_PASSWORD={env_test['TEST_ONBOARDING_BOT_PW']}",
                            "LLDAP_MAIL_FORWARD_ATTR=mailForward",
                            "LLDAP_DEFAULT_GROUPS=",
                            "ALLOW_FORWARD_EMAIL_OVERRIDE=true",
                            f"PROVISIONER_INTERNAL_TOKEN={env_test['TEST_INTERNAL_AUTH_TOKEN']}",
                            f"WEB_CSRF_SECRET={env_test['TEST_WEB_CSRF_SECRET']}",
                        ]
                    )
                    + "\n",
                    encoding="utf-8",
                )

            def dcomp(*args: str) -> subprocess.CompletedProcess[str]:
                return subprocess.run(
                    [
                        "docker",
                        "compose",
                        "-p",
                        project,
                        "--env-file",
                        str(env_path),
                        "-f",
                        str(compose_path),
                        *args,
                    ],
                    cwd=str(tmp),
                    capture_output=True,
                    text=True,
                    check=False,
                )

            def wait_healthz(url: str, timeout_s: int = 25) -> None:
                deadline = time.time() + timeout_s
                last_err: Exception | None = None
                while time.time() < deadline:
                    try:
                        with urllib.request.urlopen(url, timeout=3) as resp:
                            if resp.status == 200:
                                return
                    except Exception as exc:
                        last_err = exc
                    time.sleep(1)
                logs = dcomp("logs", "--tail=40")
                self.fail(f"Health endpoint {url} did not return 200: {last_err}\n{logs.stdout}\n{logs.stderr}")

            try:
                # 1. Deploy pinned v0.1.0
                write_env("lldap-onboarding:v0.1.0")
                up1 = dcomp("up", "-d")
                self.assertEqual(up1.returncode, 0, up1.stderr)
                wait_healthz("http://127.0.0.1:18088/healthz")

                # Create an invite and verify SQLite backup via online backup API
                cli = dcomp("exec", "-T", "provisioner", "onboarding-cli", "create-invite", "deploy@example.test")
                self.assertEqual(cli.returncode, 0, cli.stderr)
                inv_id = re.search(r"(inv_[0-9a-f]+)", cli.stdout).group(1)

                backup = dcomp(
                    "exec",
                    "-T",
                    "provisioner",
                    "python",
                    "-c",
                    "import sqlite3; "
                    "src=sqlite3.connect('/data/invites.db'); "
                    "dst=sqlite3.connect('/tmp/invites.bak.db'); "
                    "src.backup(dst); dst.close(); src.close(); "
                    "c=sqlite3.connect('/tmp/invites.bak.db'); "
                    "assert c.execute('SELECT count(*) FROM invites').fetchone()[0] == 1; "
                    "print('BACKUP_OK')",
                )
                self.assertEqual(backup.returncode, 0, backup.stderr)
                self.assertIn("BACKUP_OK", backup.stdout)

                # 2. Upgrade to pinned v0.1.1
                write_env("lldap-onboarding:v0.1.1")
                up2 = dcomp("up", "-d")
                self.assertEqual(up2.returncode, 0, up2.stderr)
                wait_healthz("http://127.0.0.1:18088/healthz")

                # 3. Rollback to pinned v0.1.0 and confirm data persisted & service healthy
                write_env("lldap-onboarding:v0.1.0")
                up3 = dcomp("up", "-d")
                self.assertEqual(up3.returncode, 0, up3.stderr)
                wait_healthz("http://127.0.0.1:18088/healthz")

                listed = dcomp("exec", "-T", "provisioner", "onboarding-cli", "list-invites")
                self.assertEqual(listed.returncode, 0, listed.stderr)
                self.assertIn(inv_id, listed.stdout)
            finally:
                dcomp("down", "-v", "--remove-orphans")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
