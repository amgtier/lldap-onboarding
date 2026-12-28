"""M1-T2 Acceptance Tests: Validation, LLDAP client, and Provisioner service against real LLDAP."""

from __future__ import annotations

import os
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
import ldap3
import pytest
from fastapi.testclient import TestClient

from onboarding.config import ProvisionerConfig
from onboarding.db import InviteDB, InviteStatus
from onboarding.lldap_client import (
    CreatedUserHandle,
    ForbiddenGroupError,
    LLDAPClient,
    LLDAPPasswordError,
    LLDAPTimeoutError,
    PasswordPolicyError,
)
from onboarding.provisioner_app import create_provisioner_app
from onboarding.provisioner_service import ProvisionerService
from onboarding.validation import (
    ValidationError,
    load_reserved_from_alias_file,
    validate_forward_email,
    validate_password,
    validate_username,
)


# ---------------------------------------------------------------------------
# 1. Validation & Security Rule Tests
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "username",
    [
        "ab",
        "09",
        "abc",
        "a1b",
        "john.doe",
        "john_doe-01",
        "a" * 20,
        "0a9",
    ],
)
def test_valid_usernames(username: str) -> None:
    validate_username(username)


@pytest.mark.parametrize(
    "username",
    [
        "",
        "a",                   # too short (1 char)
        "a.",                  # 2 chars ending with separator
        ".a",                  # 2 chars starting with separator
        "a" * 21,              # too long (21 chars)
        "Alice",               # uppercase
        ".alice",              # starts with separator
        "alice.",              # ends with separator
        "alice_",              # ends with separator
        "alice-",              # ends with separator
        "alice..bob",          # consecutive separators
        "alice._bob",          # consecutive separators
        "alice bob",           # space
        "alice\n",             # trailing newline
        "admin",               # reserved
        "root",                # reserved
        "postmaster",          # reserved
        "abuse",               # reserved
        "noreply",             # reserved
        "bind_user",           # reserved
        "onboarding_bot",      # reserved
        "hostmaster",          # reserved
        "webmaster",           # reserved
        "mail",                # reserved
        "support",             # reserved
        "security",            # reserved
        # Injection strings (LDAP / GraphQL / SQL)
        "alice)(|(uid=*))",
        "alice*)(objectClass=*",
        'alice", email: "x',
        "alice'; DROP TABLE invites;--",
        "alice\x00bob",
        "../etc/passwd",
        "a\u0661b",            # Unicode Arabic-Indic digit (non-ASCII)
    ],
)
def test_invalid_reserved_and_injection_usernames_rejected(username: str) -> None:
    with pytest.raises(ValidationError):
        validate_username(username)


def test_extra_reserved_and_mailserver_alias_file(tmp_path: Path) -> None:
    alias_file = tmp_path / "postfix-virtual.cf"
    alias_file.write_text(
        "# comment line\n"
        "ops@vatroc.net external-ops@example.com\n"
        "Billing@VATROC.NET billing@example.com\n"
        "other@otherdomain.net someone@example.com\n",
        encoding="utf-8",
    )
    aliases = load_reserved_from_alias_file(alias_file, "vatroc.net")
    assert aliases == {"ops", "billing"}

    with pytest.raises(ValidationError):
        validate_username("ops", extra_reserved=aliases)
    with pytest.raises(ValidationError):
        validate_username("billing", extra_reserved=aliases)
    with pytest.raises(ValidationError):
        validate_username("customblocked", extra_reserved={"customblocked"})
    validate_username("alloweduser", extra_reserved=aliases)


@pytest.mark.parametrize(
    "email",
    [
        "user@gmail.com",
        "first.last+tag@sub.example.org",
    ],
)
def test_valid_forward_emails(email: str) -> None:
    validate_forward_email(email, mail_domain="vatroc.net")


@pytest.mark.parametrize(
    "email",
    [
        "",
        "not-an-email",
        "user@vatroc.net",
        "USER@VATROC.NET",
        "user@VaTrOc.NeT",
        "a@example.com,b@example.com",
        "a@example.com, b@example.com",
        "a@example.com\nb@example.com",
        "a@example.com\r\nBcc: evil@example.com",
        "a@example.com;b@example.com",
        "User <a@example.com>",
        "a@localhost",
        "a..b@example.com",
        "a@example.com\x00",
    ],
)
def test_invalid_forward_emails_rejected(email: str) -> None:
    with pytest.raises(ValidationError):
        validate_forward_email(email, mail_domain="vatroc.net")


def test_password_validation_rules_and_no_leak() -> None:
    secret_short = "ShortPw123!"
    with pytest.raises(ValidationError) as exc_info:
        validate_password(secret_short, "alice123")
    assert secret_short not in str(exc_info.value)

    same_as_user = "longusername12"
    with pytest.raises(ValidationError) as exc_info2:
        validate_password(same_as_user, same_as_user)
    assert same_as_user not in str(exc_info2.value)

    with pytest.raises(ValidationError):
        validate_password("LONGUSERNAME12", "longusername12")

    validate_password("ValidStr0ngPassw0rd!", "alice123")


def test_lldap_groups_cannot_include_lldap_admin_or_builtin() -> None:
    with pytest.raises(ValueError):
        ProvisionerConfig(
            lldap_bot_password="TestPassword1234",
            lldap_default_groups=("lldap_admin",),
        )
    with pytest.raises(ValueError):
        ProvisionerConfig(
            lldap_bot_password="TestPassword1234",
            lldap_default_groups=("LLDAP_STRICT_READONLY",),
        )


def test_lldap_client_forbids_arbitrary_graphql_and_forged_delete() -> None:
    client = LLDAPClient(
        http_url="http://lldap:17170",
        ldap_url="ldap://lldap:3890",
        base_dn="dc=vatroc,dc=net",
        users_dn="ou=people,dc=vatroc,dc=net",
        bot_username="onboarding_bot",
        bot_password="DummyBotPassword123",
    )
    assert not hasattr(client, "graphql")
    assert not hasattr(client, "execute_graphql")
    assert not hasattr(client, "query")

    forged = CreatedUserHandle(user_id="m0forward", _mint_token="forged")
    with pytest.raises(PermissionError):
        client.rollback_delete_user(forged)
    with pytest.raises(PermissionError):
        client.set_password(forged, "ValidStr0ngPassw0rd!")
    with pytest.raises(ForbiddenGroupError):
        client.add_user_to_groups(forged, ["lldap_admin"])


# ---------------------------------------------------------------------------
# 2. Real LLDAP Integration Tests (no mocks for LLDAP!)
# ---------------------------------------------------------------------------

def _real_lldap_available() -> bool:
    return bool(os.environ.get("TEST_ONBOARDING_BOT_PW"))


def _make_real_config(db_path: Path) -> ProvisionerConfig:
    return ProvisionerConfig(
        mail_domain="vatroc.net",
        invite_base_url="https://invite.vatroc.net/mail",
        db_path=str(db_path),
        lldap_http_url=os.environ.get("TEST_LLDAP_HTTP_URL", "http://lldap:17170"),
        lldap_ldap_url=os.environ.get("TEST_LLDAP_LDAP_URL", "ldap://lldap:3890"),
        lldap_base_dn="dc=vatroc,dc=net",
        lldap_users_dn="ou=people,dc=vatroc,dc=net",
        lldap_ldap_use_tls=False,
        lldap_bot_username="onboarding_bot",
        lldap_bot_password=os.environ["TEST_ONBOARDING_BOT_PW"],
        lldap_mail_forward_attr="mailForward",
        lldap_default_groups=(),
        allow_forward_email_override=True,
        lldap_timeout_seconds=10.0,
    )


def _ldap_bind_check(ldap_url: str, username: str, password: str) -> bool:
    server = ldap3.Server(ldap_url, connect_timeout=5)
    user_dn = f"uid={username},ou=people,dc=vatroc,dc=net"
    conn = ldap3.Connection(server, user=user_dn, password=password, receive_timeout=5)
    try:
        return bool(conn.bind())
    finally:
        if conn.bound:
            conn.unbind()


def _ldap_user_entry(ldap_url: str, bot_pw: str, username: str) -> dict | None:
    server = ldap3.Server(ldap_url, connect_timeout=5)
    bot_dn = "uid=onboarding_bot,ou=people,dc=vatroc,dc=net"
    conn = ldap3.Connection(server, user=bot_dn, password=bot_pw, auto_bind=True, receive_timeout=5)
    try:
        conn.search(
            search_base="ou=people,dc=vatroc,dc=net",
            search_filter=f"(uid={username})",
            attributes=["uid", "mail", "mailForward", "memberOf"],
        )
        if not conn.entries:
            return None
        entry = conn.entries[0]
        return {
            "uid": str(entry.uid),
            "mail": str(entry.mail),
            "mailForward": str(entry.mailForward) if "mailForward" in entry else None,
            "memberOf": [str(v) for v in entry.memberOf] if "memberOf" in entry else [],
        }
    finally:
        conn.unbind()


def _cleanup_lldap_user_via_admin(http_url: str, bot_pw: str, username: str) -> None:
    """Test-only cleanup helper using onboarding_bot GraphQL login."""
    with httpx.Client(timeout=10.0) as client:
        login = client.post(
            f"{http_url}/auth/simple/login",
            json={"username": "onboarding_bot", "password": bot_pw},
        )
        if login.status_code != 200:
            return
        jwt = login.json()["token"]
        client.post(
            f"{http_url}/api/graphql",
            headers={"Authorization": f"Bearer {jwt}"},
            json={
                "query": "mutation($id: String!) { deleteUser(userId: $id) { ok } }",
                "variables": {"id": username},
            },
        )


@pytest.mark.skipif(not _real_lldap_available(), reason="Real LLDAP env vars not set")
def test_real_lldap_valid_expired_revoked_and_reused_tokens(tmp_path: Path) -> None:
    cfg = _make_real_config(tmp_path / "invites.db")
    db = InviteDB(cfg.db_path)
    lldap = LLDAPClient.from_config(cfg)
    svc = ProvisionerService(cfg, db, lldap)

    suffix = str(int(time.time()))[-6:]
    uname = f"m1ok{suffix}"
    pw = f"M1ValidPassw0rd{suffix}!"
    fwd = f"m1ok-{suffix}@example.test"

    try:
        # Valid token succeeds
        inv, token = db.create_invite("invited@example.test", ttl_hours=24)
        res = svc.redeem(token, uname, fwd, pw)
        assert res.ok is True, f"Redeem failed: {res}"
        assert res.email == f"{uname}@vatroc.net"
        assert res.forward_email == fwd

        # Verify in real LLDAP: attributes, no lldap_* groups, and LDAP bind works!
        entry = _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, uname)
        assert entry is not None
        assert entry["mail"] == f"{uname}@vatroc.net"
        assert entry["mailForward"] == fwd
        assert not any("lldap_" in g.lower() for g in entry["memberOf"])
        assert _ldap_bind_check(cfg.lldap_ldap_url, uname, pw) is True

        # Reuse of same token fails
        reuse = svc.redeem(token, f"m1re{suffix}", fwd, pw)
        assert reuse.ok is False
        assert reuse.status_code == 400
        assert _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, f"m1re{suffix}") is None

        # Expired token fails
        past = datetime.now(timezone.utc) - timedelta(hours=4)
        _, exp_tok = db.create_invite("exp@example.test", ttl_hours=1, now=past)
        exp_res = svc.redeem(exp_tok, f"m1ex{suffix}", fwd, pw)
        assert exp_res.ok is False
        assert _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, f"m1ex{suffix}") is None

        # Revoked token fails
        rev_inv, rev_tok = db.create_invite("rev@example.test", ttl_hours=24)
        db.revoke_invite(rev_inv.id)
        rev_res = svc.redeem(rev_tok, f"m1rv{suffix}", fwd, pw)
        assert rev_res.ok is False
        assert _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, f"m1rv{suffix}") is None
    finally:
        _cleanup_lldap_user_via_admin(cfg.lldap_http_url, cfg.lldap_bot_password, uname)


@pytest.mark.skipif(not _real_lldap_available(), reason="Real LLDAP env vars not set")
def test_real_lldap_20_concurrent_redeems_create_exactly_one_account(tmp_path: Path) -> None:
    cfg = _make_real_config(tmp_path / "invites.db")
    db = InviteDB(cfg.db_path)
    lldap = LLDAPClient.from_config(cfg)
    svc = ProvisionerService(cfg, db, lldap)

    suffix = str(int(time.time()))[-6:]
    _, token = db.create_invite("race@example.test", ttl_hours=24)
    usernames = [f"m1r{i:02d}{suffix}" for i in range(20)]

    barrier = threading.Barrier(20)
    results = []
    lock = threading.Lock()

    def worker(idx: int) -> None:
        barrier.wait(timeout=10)
        r = svc.redeem(
            token,
            usernames[idx],
            f"race-{idx}@example.test",
            f"RacePassw0rd{idx:02d}{suffix}!",
        )
        with lock:
            results.append((usernames[idx], r))

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)

    try:
        successes = [(u, r) for u, r in results if r.ok]
        assert len(successes) == 1, f"Expected exactly 1 success, got {len(successes)}: {results}"
        created_in_lldap = [
            u for u in usernames
            if _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, u) is not None
        ]
        assert created_in_lldap == [successes[0][0]]
    finally:
        for u in usernames:
            _cleanup_lldap_user_via_admin(cfg.lldap_http_url, cfg.lldap_bot_password, u)


@pytest.mark.skipif(not _real_lldap_available(), reason="Real LLDAP env vars not set")
def test_real_lldap_existing_user_untouched_and_token_released(tmp_path: Path) -> None:
    cfg = _make_real_config(tmp_path / "invites.db")
    db = InviteDB(cfg.db_path)
    lldap = LLDAPClient.from_config(cfg)
    svc = ProvisionerService(cfg, db, lldap)

    m0_pw = os.environ["TEST_M0_USER_PW"]
    before = _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, "m0forward")
    assert before is not None
    assert _ldap_bind_check(cfg.lldap_ldap_url, "m0forward", m0_pw) is True

    inv, token = db.create_invite("collide@example.test", ttl_hours=24)
    res = svc.redeem(token, "m0forward", "attacker@example.test", "AttackerNewPw12345!")
    assert res.ok is False
    assert res.status_code == 409

    # Existing user password and attributes MUST NOT have changed
    after = _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, "m0forward")
    assert after == before
    assert _ldap_bind_check(cfg.lldap_ldap_url, "m0forward", m0_pw) is True
    assert _ldap_bind_check(cfg.lldap_ldap_url, "m0forward", "AttackerNewPw12345!") is False

    # Token MUST be released back to unused
    check = db.check_token(token)
    assert check.valid is True
    assert db.get_invite(inv.id).status == InviteStatus.UNUSED


@pytest.mark.skipif(not _real_lldap_available(), reason="Real LLDAP env vars not set")
def test_real_lldap_password_failure_rolls_back_created_user(tmp_path: Path) -> None:
    cfg = _make_real_config(tmp_path / "invites.db")
    db = InviteDB(cfg.db_path)

    class FailingPasswordLLDAPClient(LLDAPClient):
        def __init__(self, *args, exc_to_raise: Exception, **kwargs) -> None:
            super().__init__(*args, **kwargs)
            self._exc_to_raise = exc_to_raise

        def set_password(self, handle: CreatedUserHandle, password: str) -> None:
            raise self._exc_to_raise

    suffix = str(int(time.time()))[-6:]

    # Case A: PasswordPolicyError -> user deleted in real LLDAP, token released back to unused
    u_policy = f"m1pol{suffix}"
    client_policy = FailingPasswordLLDAPClient(
        http_url=cfg.lldap_http_url,
        ldap_url=cfg.lldap_ldap_url,
        base_dn=cfg.lldap_base_dn,
        users_dn=cfg.lldap_users_dn,
        bot_username=cfg.lldap_bot_username,
        bot_password=cfg.lldap_bot_password,
        mail_forward_attr=cfg.lldap_mail_forward_attr,
        exc_to_raise=PasswordPolicyError("Password rejected by LLDAP policy"),
    )
    svc_policy = ProvisionerService(cfg, db, client_policy)
    inv_a, tok_a = db.create_invite("pol@example.test", ttl_hours=24)
    res_a = svc_policy.redeem(tok_a, u_policy, "pol@example.test", "ValidLengthPw1234!")
    assert res_a.ok is False
    assert res_a.status_code == 400
    assert _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, u_policy) is None
    assert db.get_invite(inv_a.id).status == InviteStatus.UNUSED

    # Case B: Generic LDAP password error -> user deleted in real LLDAP, no leftover account
    u_err = f"m1err{suffix}"
    client_err = FailingPasswordLLDAPClient(
        http_url=cfg.lldap_http_url,
        ldap_url=cfg.lldap_ldap_url,
        base_dn=cfg.lldap_base_dn,
        users_dn=cfg.lldap_users_dn,
        bot_username=cfg.lldap_bot_username,
        bot_password=cfg.lldap_bot_password,
        mail_forward_attr=cfg.lldap_mail_forward_attr,
        exc_to_raise=LLDAPPasswordError("Simulated LDAP permission error"),
    )
    svc_err = ProvisionerService(cfg, db, client_err)
    inv_b, tok_b = db.create_invite("err@example.test", ttl_hours=24)
    res_b = svc_err.redeem(tok_b, u_err, "err@example.test", "ValidLengthPw1234!")
    assert res_b.ok is False
    assert _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, u_err) is None
    assert db.get_invite(inv_b.id).status == InviteStatus.UNUSED

    # Case C: Timeout during set_password -> rollback runs, token stays CLAIMED for admin CLI
    u_to = f"m1tmo{suffix}"
    client_to = FailingPasswordLLDAPClient(
        http_url=cfg.lldap_http_url,
        ldap_url=cfg.lldap_ldap_url,
        base_dn=cfg.lldap_base_dn,
        users_dn=cfg.lldap_users_dn,
        bot_username=cfg.lldap_bot_username,
        bot_password=cfg.lldap_bot_password,
        mail_forward_attr=cfg.lldap_mail_forward_attr,
        exc_to_raise=LLDAPTimeoutError("Simulated LDAP timeout"),
    )
    svc_to = ProvisionerService(cfg, db, client_to)
    inv_c, tok_c = db.create_invite("tmo@example.test", ttl_hours=24)
    res_c = svc_to.redeem(tok_c, u_to, "tmo@example.test", "ValidLengthPw1234!")
    assert res_c.ok is False
    assert _ldap_user_entry(cfg.lldap_ldap_url, cfg.lldap_bot_password, u_to) is None
    assert db.get_invite(inv_c.id).status == InviteStatus.CLAIMED


def test_provisioner_http_422_redacts_password_and_token(tmp_path: Path) -> None:
    cfg = ProvisionerConfig(
        db_path=str(tmp_path / "invites.db"),
        lldap_bot_password="DummyBotPassword123",
    )
    db = InviteDB(cfg.db_path)
    lldap = LLDAPClient.from_config(cfg)
    app = create_provisioner_app(cfg, db, lldap)
    client = TestClient(app)

    secret_pw = "SuperSecretPassw0rd999!"
    secret_tok = "SuperSecretTokenValue999"
    # Send malformed payload (missing required field `username`) to trigger FastAPI 422
    resp = client.post(
        "/internal/redeem",
        json={"token": secret_tok, "forward_email": "x@example.com", "password": secret_pw},
    )
    assert resp.status_code == 422
    assert secret_pw not in resp.text
    assert secret_tok not in resp.text


def test_provisioner_internal_auth_and_missing_aliases_file_fail_closed(tmp_path: Path) -> None:
    # M4: Missing MAILSERVER_ALIASES_FILE fails closed at config initialization
    with pytest.raises(ValueError, match="MAILSERVER_ALIASES_FILE"):
        ProvisionerConfig(
            db_path=str(tmp_path / "invites.db"),
            lldap_bot_password="DummyBotPassword123",
            mailserver_aliases_file=str(tmp_path / "nonexistent-virtual.cf"),
        )

    # M2: PROVISIONER_INTERNAL_TOKEN rejects unauthorized callers on /internal/*
    cfg = ProvisionerConfig(
        db_path=str(tmp_path / "invites.db"),
        lldap_bot_password="DummyBotPassword123",
        internal_auth_token="expected-internal-bearer-secret",
    )
    app = create_provisioner_app(cfg, InviteDB(cfg.db_path), LLDAPClient.from_config(cfg))
    client = TestClient(app)

    r_unauth = client.post("/internal/check", json={"token": "abc"})
    assert r_unauth.status_code == 401
    r_wrong = client.post(
        "/internal/check",
        headers={"Authorization": "Bearer wrong-token"},
        json={"token": "abc"},
    )
    assert r_wrong.status_code == 401
    r_ok = client.post(
        "/internal/check",
        headers={"Authorization": "Bearer expected-internal-bearer-secret"},
        json={"token": "abc"},
    )
    assert r_ok.status_code == 400  # authorized caller, invalid invite token

    r_create_unauth = client.post(
        "/internal/create-invite",
        json={"admin_username": "admin", "admin_password": "pw"},
    )
    assert r_create_unauth.status_code == 401


@pytest.mark.skipif(not _real_lldap_available(), reason="Real LLDAP env vars not set")
def test_real_lldap_admin_create_invite_enforces_lldap_admin_group(tmp_path: Path) -> None:
    cfg = _make_real_config(tmp_path / "invites.db")
    db = InviteDB(cfg.db_path)
    lldap = LLDAPClient.from_config(cfg)
    svc = ProvisionerService(cfg, db, lldap)

    admin_pw = os.environ["TEST_LLDAP_ADMIN_PW"]
    m0_pw = os.environ["TEST_M0_USER_PW"]

    # 1. Wrong password rejected (403)
    bad_pw = svc.create_invite_as_admin("admin", "WrongAdminPass123!", invited_email="", ttl_hours=168)
    assert bad_pw.ok is False
    assert bad_pw.status_code == 403

    # 2. Valid non-admin user (m0forward) rejected (403)
    non_admin = svc.create_invite_as_admin("m0forward", m0_pw, invited_email="", ttl_hours=168)
    assert non_admin.ok is False
    assert non_admin.status_code == 403

    # 3. Valid lldap_admin user succeeds with empty email & 168h TTL
    ok_empty = svc.create_invite_as_admin("admin", admin_pw, invited_email="", ttl_hours=168)
    assert ok_empty.ok is True
    assert ok_empty.status_code == 200
    assert ok_empty.invite_url and "/mail/invite/" in ok_empty.invite_url
    assert ok_empty.invited_email == ""
    raw_token = ok_empty.invite_url.rsplit("/", 1)[-1]
    assert db.check_token(raw_token).valid is True

    # 4. Rejects @vatroc.net as optional email even for admin
    bad_email = svc.create_invite_as_admin("admin", admin_pw, invited_email="loop@vatroc.net", ttl_hours=168)
    assert bad_email.ok is False
    assert bad_email.status_code == 400
