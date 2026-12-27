"""M1-T3 Acceptance Tests: Provisioner Admin CLI."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from onboarding.cli import run_cli
from onboarding.db import InviteDB, InviteStatus


def test_cli_create_list_and_revoke_invite(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    db_path = tmp_path / "invites.db"
    env = {
        "PROVISIONER_DB_PATH": str(db_path),
        "INVITE_BASE_URL": "https://invite.vatroc.net/mail",
        "MAIL_DOMAIN": "vatroc.net",
    }

    # create-invite
    rc = run_cli(["create-invite", "newpilot@example.org", "--ttl-hours", "24"], env=env)
    assert rc == 0
    out = capsys.readouterr().out
    url_match = re.search(r"https://invite\.vatroc\.net/mail/invite/([A-Za-z0-9_-]+)", out)
    assert url_match is not None, f"Invite URL missing from output: {out}"
    raw_token = url_match.group(1)
    assert len(raw_token) >= 40

    id_match = re.search(r"(inv_[0-9a-f]+)", out)
    assert id_match is not None
    invite_id = id_match.group(1)

    # list-invites must show invite metadata and NEVER contain raw token
    rc = run_cli(["list-invites"], env=env)
    assert rc == 0
    list_out = capsys.readouterr().out
    assert invite_id in list_out
    assert "newpilot@example.org" in list_out
    assert "unused" in list_out
    assert raw_token not in list_out

    # revoke-invite
    rc = run_cli(["revoke-invite", invite_id], env=env)
    assert rc == 0
    capsys.readouterr()

    db = InviteDB(db_path)
    assert db.check_token(raw_token).valid is False
    assert db.check_token(raw_token).reason == "revoked"

    # revoking again fails cleanly
    rc = run_cli(["revoke-invite", invite_id], env=env)
    assert rc != 0
    capsys.readouterr()


def test_cli_rejects_invalid_email_and_vatroc_domain(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    env = {
        "PROVISIONER_DB_PATH": str(tmp_path / "invites.db"),
        "INVITE_BASE_URL": "https://invite.vatroc.net/mail",
        "MAIL_DOMAIN": "vatroc.net",
    }
    rc = run_cli(["create-invite", "someone@vatroc.net"], env=env)
    assert rc != 0
    capsys.readouterr()

    rc = run_cli(["create-invite", "bad-email"], env=env)
    assert rc != 0
    capsys.readouterr()


def test_cli_claimed_recovery_reset_and_mark_used(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "invites.db"
    env = {
        "PROVISIONER_DB_PATH": str(db_path),
        "INVITE_BASE_URL": "https://invite.vatroc.net/mail",
        "MAIL_DOMAIN": "vatroc.net",
    }
    db = InviteDB(db_path)

    # Stuck invite 1 -> reset-invite -> unused
    inv1, tok1 = db.create_invite("stuck1@example.org", ttl_hours=48)
    assert db.claim_token(tok1) is not None
    db.record_claim_failure(inv1.id, "cleanup_failed")

    rc = run_cli(["reset-invite", inv1.id], env=env)
    assert rc == 0
    capsys.readouterr()
    assert db.get_invite(inv1.id).status == InviteStatus.UNUSED
    assert db.check_token(tok1).valid is True

    # Stuck invite 2 -> mark-used -> used
    inv2, tok2 = db.create_invite("stuck2@example.org", ttl_hours=48)
    assert db.claim_token(tok2) is not None
    db.record_claim_failure(inv2.id, "timeout")

    rc = run_cli(["mark-used", inv2.id, "pilot02"], env=env)
    assert rc == 0
    capsys.readouterr()
    rec2 = db.get_invite(inv2.id)
    assert rec2.status == InviteStatus.USED
    assert rec2.created_username == "pilot02"

    # mark-used on non-claimed invite fails cleanly
    rc = run_cli(["mark-used", inv2.id, "pilot02"], env=env)
    assert rc != 0
    capsys.readouterr()


def test_cli_create_invite_without_email_is_optional(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    db_path = tmp_path / "invites.db"
    env = {
        "PROVISIONER_DB_PATH": str(db_path),
        "INVITE_BASE_URL": "https://invite.vatroc.net/mail",
        "MAIL_DOMAIN": "vatroc.net",
    }

    rc = run_cli(["create-invite", "--ttl-hours", "168"], env=env)
    assert rc == 0
    out = capsys.readouterr().out
    url_match = re.search(r"https://invite\.vatroc\.net/mail/invite/([A-Za-z0-9_-]+)", out)
    assert url_match is not None
    raw_token = url_match.group(1)

    db = InviteDB(db_path)
    check = db.check_token(raw_token)
    assert check.valid is True
    assert check.invited_email == ""

    rc = run_cli(["list-invites"], env=env)
    assert rc == 0
    list_out = capsys.readouterr().out
    assert "unused" in list_out
    assert raw_token not in list_out
