"""Tests for the interactive production deployment script (scripts/deploy.sh)."""

from __future__ import annotations

import subprocess
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DEPLOY_SCRIPT = ROOT_DIR / "scripts" / "deploy.sh"


class TestDeployScript(unittest.TestCase):
    def test_bash_syntax_valid(self) -> None:
        res = subprocess.run(
            ["bash", "-n", str(DEPLOY_SCRIPT)],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)

    def test_quit_at_step_1_makes_no_changes(self) -> None:
        res = subprocess.run(
            ["bash", str(DEPLOY_SCRIPT)],
            input="q\n",
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("Step 1: Pre-flight Checks", res.stdout)
        self.assertIn("Deployment aborted by user at Step 1", res.stdout)

    def test_skip_all_9_steps_exits_cleanly(self) -> None:
        # Skipping every step must prompt for all 9 steps and exit 0 without modifying anything
        res = subprocess.run(
            ["bash", str(DEPLOY_SCRIPT)],
            input="s\n" * 9,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        for n in range(1, 10):
            self.assertIn(f"Step {n}:", res.stdout)
            self.assertIn(f"Skipping Step {n}.", res.stdout)
        self.assertIn("Interactive deployment workflow finished.", res.stdout)

    def test_validation_helpers_reject_latest_and_unsafe_passwords(self) -> None:
        check_cmd = f"""
        source "{DEPLOY_SCRIPT}"
        validate_image_tag "ghcr.io/amgtier/lldap-onboarding:v0.1.0"
        ! validate_image_tag "ghcr.io/amgtier/lldap-onboarding:latest"
        ! validate_image_tag "ghcr.io/amgtier/lldap-onboarding"
        validate_alnum_password "AbCdEfGh1234567890"
        ! validate_alnum_password "short123"
        ! validate_alnum_password "HasSemicolon;1234567"
        ! validate_alnum_password 'HasDollar$12345678'
        ! validate_alnum_password "HasHash#1234567890"
        echo "HELPERS_OK"
        """
        res = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", check_cmd],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"Helper validation failed: {res.stdout} {res.stderr}")
        self.assertIn("HELPERS_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
