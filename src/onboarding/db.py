"""SQLite invite token store with WAL mode, SHA-256 hashing, and atomic transitions."""

from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Iterator


class InviteStatus(str, Enum):
    UNUSED = "unused"
    CLAIMED = "claimed"
    USED = "used"
    REVOKED = "revoked"


@dataclass(frozen=True)
class InviteRecord:
    id: str
    invited_email: str
    status: InviteStatus
    created_at: str
    expires_at: str
    claimed_at: str | None = None
    used_at: str | None = None
    revoked_at: str | None = None
    created_username: str | None = None
    last_error: str | None = None


@dataclass(frozen=True)
class TokenCheckResult:
    valid: bool
    reason: str | None = None
    invite_id: str | None = None
    invited_email: str | None = None
    expires_at: str | None = None


def _utc_str(dt: datetime | None = None) -> str:
    value = dt if dt is not None else datetime.now(timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


class InviteDB:
    """Thread- and multi-worker-safe SQLite store for one-time onboarding invites."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=10.0,
            isolation_level=None,  # explicit BEGIN IMMEDIATE for write concurrency
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE;")
            yield conn
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("BEGIN IMMEDIATE;")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS invites (
                    id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    invited_email TEXT NOT NULL,
                    status TEXT NOT NULL CHECK (status IN ('unused', 'claimed', 'used', 'revoked')),
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    claimed_at TEXT,
                    used_at TEXT,
                    revoked_at TEXT,
                    created_username TEXT,
                    last_error TEXT
                );
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_invites_status ON invites (status);"
            )
            conn.execute("COMMIT;")
        except Exception:
            try:
                conn.execute("ROLLBACK;")
            except sqlite3.Error:
                pass
            raise
        finally:
            conn.close()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> InviteRecord:
        return InviteRecord(
            id=row["id"],
            invited_email=row["invited_email"],
            status=InviteStatus(row["status"]),
            created_at=row["created_at"],
            expires_at=row["expires_at"],
            claimed_at=row["claimed_at"],
            used_at=row["used_at"],
            revoked_at=row["revoked_at"],
            created_username=row["created_username"],
            last_error=row["last_error"],
        )

    def create_invite(
        self,
        invited_email: str = "",
        ttl_hours: int = 48,
        *,
        now: datetime | None = None,
    ) -> tuple[InviteRecord, str]:
        if ttl_hours <= 0:
            raise ValueError("ttl_hours must be positive")
        current = now.astimezone(timezone.utc) if now is not None else datetime.now(timezone.utc)
        expires = current + timedelta(hours=ttl_hours)

        invite_id = f"inv_{secrets.token_hex(8)}"
        raw_token = secrets.token_urlsafe(32)
        token_digest = hash_token(raw_token)
        created_s = _utc_str(current)
        expires_s = _utc_str(expires)

        with self._write_tx() as conn:
            conn.execute(
                """
                INSERT INTO invites (id, token_hash, invited_email, status, created_at, expires_at)
                VALUES (?, ?, ?, 'unused', ?, ?)
                """,
                (invite_id, token_digest, invited_email, created_s, expires_s),
            )
            row = conn.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()
        assert row is not None
        return self._row_to_record(row), raw_token

    def check_token(self, raw_token: str, *, now: datetime | None = None) -> TokenCheckResult:
        if not raw_token:
            return TokenCheckResult(valid=False, reason="invalid")
        token_digest = hash_token(raw_token)
        now_s = _utc_str(now)

        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id, invited_email, status, expires_at FROM invites WHERE token_hash = ?",
                (token_digest,),
            ).fetchone()
        finally:
            conn.close()

        if row is None:
            return TokenCheckResult(valid=False, reason="invalid")
        status = InviteStatus(row["status"])
        if status == InviteStatus.REVOKED:
            return TokenCheckResult(valid=False, reason="revoked", invite_id=row["id"])
        if status == InviteStatus.USED:
            return TokenCheckResult(valid=False, reason="used", invite_id=row["id"])
        if status == InviteStatus.CLAIMED:
            return TokenCheckResult(valid=False, reason="claimed", invite_id=row["id"])
        if row["expires_at"] <= now_s:
            return TokenCheckResult(valid=False, reason="expired", invite_id=row["id"])
        return TokenCheckResult(
            valid=True,
            invite_id=row["id"],
            invited_email=row["invited_email"],
            expires_at=row["expires_at"],
        )

    def claim_token(self, raw_token: str, *, now: datetime | None = None) -> InviteRecord | None:
        """Atomically transition an unused, non-expired, non-revoked token to claimed.

        Returns the claimed InviteRecord iff exactly 1 row was affected; else None.
        """
        if not raw_token:
            return None
        token_digest = hash_token(raw_token)
        now_s = _utc_str(now)

        with self._write_tx() as conn:
            cursor = conn.execute(
                """
                UPDATE invites
                   SET status = 'claimed',
                       claimed_at = ?,
                       last_error = NULL
                 WHERE token_hash = ?
                   AND status = 'unused'
                   AND expires_at > ?
                """,
                (now_s, token_digest, now_s),
            )
            if cursor.rowcount != 1:
                return None
            row = conn.execute(
                "SELECT * FROM invites WHERE token_hash = ?",
                (token_digest,),
            ).fetchone()
        assert row is not None
        return self._row_to_record(row)

    def mark_used(self, invite_id: str, username: str, *, now: datetime | None = None) -> None:
        now_s = _utc_str(now)
        with self._write_tx() as conn:
            cursor = conn.execute(
                """
                UPDATE invites
                   SET status = 'used',
                       used_at = ?,
                       created_username = ?,
                       last_error = NULL
                 WHERE id = ?
                   AND status = 'claimed'
                """,
                (now_s, username, invite_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Invite {invite_id} cannot be marked used (not in claimed state)")

    def release_claim(self, invite_id: str, error_note: str | None = None) -> None:
        with self._write_tx() as conn:
            cursor = conn.execute(
                """
                UPDATE invites
                   SET status = 'unused',
                       claimed_at = NULL,
                       last_error = ?
                 WHERE id = ?
                   AND status = 'claimed'
                """,
                (error_note, invite_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Invite {invite_id} cannot be released (not in claimed state)")

    def record_claim_failure(self, invite_id: str, error_note: str) -> None:
        """Keep invite in `claimed` state and record sanitized failure note for admin review."""
        with self._write_tx() as conn:
            cursor = conn.execute(
                """
                UPDATE invites
                   SET last_error = ?
                 WHERE id = ?
                   AND status = 'claimed'
                """,
                (error_note, invite_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Invite {invite_id} not in claimed state")

    def revoke_invite(self, invite_id: str, *, now: datetime | None = None) -> InviteRecord:
        now_s = _utc_str(now)
        with self._write_tx() as conn:
            cursor = conn.execute(
                """
                UPDATE invites
                   SET status = 'revoked',
                       revoked_at = ?
                 WHERE id = ?
                   AND status = 'unused'
                """,
                (now_s, invite_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Invite {invite_id} cannot be revoked (missing or not unused)")
            row = conn.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()
        assert row is not None
        return self._row_to_record(row)

    def reset_invite(self, invite_id: str) -> InviteRecord:
        """Admin recovery: return a stuck `claimed` invite back to `unused`."""
        with self._write_tx() as conn:
            cursor = conn.execute(
                """
                UPDATE invites
                   SET status = 'unused',
                       claimed_at = NULL,
                       last_error = 'admin_reset'
                 WHERE id = ?
                   AND status = 'claimed'
                """,
                (invite_id,),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Invite {invite_id} cannot be reset (missing or not claimed)")
            row = conn.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()
        assert row is not None
        return self._row_to_record(row)

    def admin_mark_used(
        self,
        invite_id: str,
        username: str,
        *,
        now: datetime | None = None,
    ) -> InviteRecord:
        """Admin recovery: finalize a stuck `claimed` invite as `used`."""
        now_s = _utc_str(now)
        with self._write_tx() as conn:
            cursor = conn.execute(
                """
                UPDATE invites
                   SET status = 'used',
                       used_at = ?,
                       created_username = ?,
                       last_error = 'admin_marked_used'
                 WHERE id = ?
                   AND status = 'claimed'
                """,
                (now_s, username, invite_id),
            )
            if cursor.rowcount != 1:
                raise ValueError(f"Invite {invite_id} cannot be marked used (missing or not claimed)")
            row = conn.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()
        assert row is not None
        return self._row_to_record(row)

    def list_invites(self) -> list[InviteRecord]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT * FROM invites ORDER BY created_at DESC"
            ).fetchall()
        finally:
            conn.close()
        return [self._row_to_record(r) for r in rows]

    def get_invite(self, invite_id: str) -> InviteRecord | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM invites WHERE id = ?", (invite_id,)).fetchone()
        finally:
            conn.close()
        return self._row_to_record(row) if row is not None else None
