"""M1-T1 Acceptance Tests: SQLite token database & atomic state transitions."""

from __future__ import annotations

import hashlib
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from onboarding.db import InviteDB, InviteStatus


def test_create_invite_stores_only_sha256_hash(tmp_path: Path) -> None:
    db_path = tmp_path / "invites.db"
    db = InviteDB(db_path)

    invite, raw_token = db.create_invite("alice@example.com", ttl_hours=48)
    assert len(raw_token) >= 40
    assert invite.status == InviteStatus.UNUSED
    assert invite.invited_email == "alice@example.com"

    # Confirm WAL mode is enabled and raw token does NOT appear anywhere in SQLite
    conn = sqlite3.connect(db_path)
    journal_mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    assert journal_mode.lower() == "wal"

    rows = conn.execute("SELECT id, token_hash, status FROM invites").fetchall()
    assert len(rows) == 1
    expected_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    assert rows[0][1] == expected_hash
    assert raw_token not in str(rows)
    conn.close()

    # Raw DB bytes must not contain the plaintext token
    raw_bytes = db_path.read_bytes()
    assert raw_token.encode("utf-8") not in raw_bytes


def test_state_transitions_and_rejections(tmp_path: Path) -> None:
    db = InviteDB(tmp_path / "invites.db")

    # 1. Valid unused -> claimed -> used
    inv, token = db.create_invite("bob@example.com", ttl_hours=24)
    check = db.check_token(token)
    assert check.valid is True
    assert check.invited_email == "bob@example.com"

    claimed = db.claim_token(token)
    assert claimed is not None
    assert claimed.id == inv.id
    assert claimed.status == InviteStatus.CLAIMED

    # Re-claiming while claimed must fail
    assert db.claim_token(token) is None

    db.mark_used(claimed.id, "bobuser")
    assert db.check_token(token).valid is False
    assert db.check_token(token).reason == "used"
    assert db.claim_token(token) is None

    # 2. Expired token cannot be checked as valid or claimed
    past_now = datetime.now(timezone.utc) - timedelta(hours=5)
    exp_inv, exp_token = db.create_invite("exp@example.com", ttl_hours=1, now=past_now)
    assert exp_inv.status == InviteStatus.UNUSED
    exp_check = db.check_token(exp_token)
    assert exp_check.valid is False
    assert exp_check.reason == "expired"
    assert db.claim_token(exp_token) is None

    # 3. Revoked token cannot be checked as valid or claimed
    rev_inv, rev_token = db.create_invite("rev@example.com", ttl_hours=24)
    db.revoke_invite(rev_inv.id)
    rev_check = db.check_token(rev_token)
    assert rev_check.valid is False
    assert rev_check.reason == "revoked"
    assert db.claim_token(rev_token) is None


def test_release_and_admin_claimed_recovery(tmp_path: Path) -> None:
    db = InviteDB(tmp_path / "invites.db")

    # Claim -> release back to unused -> re-claim succeeds
    inv1, tok1 = db.create_invite("retry@example.com", ttl_hours=24)
    claimed1 = db.claim_token(tok1)
    assert claimed1 is not None
    db.release_claim(claimed1.id, error_note="user_exists")
    assert db.check_token(tok1).valid is True
    claimed1_again = db.claim_token(tok1)
    assert claimed1_again is not None

    # Stuck in claimed -> admin reset-invite restores unused
    db.record_claim_failure(claimed1_again.id, "cleanup_timeout")
    assert db.check_token(tok1).valid is False
    assert db.check_token(tok1).reason == "claimed"
    db.reset_invite(claimed1_again.id)
    assert db.check_token(tok1).valid is True

    # Stuck in claimed -> admin mark-used finalizes
    inv2, tok2 = db.create_invite("stuck@example.com", ttl_hours=24)
    claimed2 = db.claim_token(tok2)
    assert claimed2 is not None
    db.record_claim_failure(claimed2.id, "unknown_outcome")
    db.admin_mark_used(claimed2.id, "stuckuser")
    listed = {i.id: i for i in db.list_invites()}
    assert listed[inv2.id].status == InviteStatus.USED
    assert listed[inv2.id].created_username == "stuckuser"
    assert db.claim_token(tok2) is None


def test_20_concurrent_claims_allow_exactly_one_winner(tmp_path: Path) -> None:
    db = InviteDB(tmp_path / "invites.db")
    _, token = db.create_invite("race@example.com", ttl_hours=24)

    barrier = threading.Barrier(20)
    results: list[object] = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def worker() -> None:
        try:
            barrier.wait(timeout=10)
            res = db.claim_token(token)
            with lock:
                results.append(res)
        except Exception as exc:  # pragma: no cover
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)

    assert errors == [], f"Unexpected concurrency errors: {errors}"
    winners = [r for r in results if r is not None]
    assert len(winners) == 1
    assert len(results) == 20
