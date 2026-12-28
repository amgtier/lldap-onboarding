"""M2-T1 Acceptance Tests: Web form, error pages, security headers, CSRF, autoescape, tampering."""

from __future__ import annotations

import logging
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from onboarding.config import WebConfig
from onboarding.web_app import ProvisionerHTTPClient, compute_csrf_token, create_web_app


class RecordingProvisionerClient(ProvisionerHTTPClient):
    """In-process stub recording exact payloads forwarded from web -> provisioner."""

    def __init__(self) -> None:
        super().__init__(base_url="http://provisioner:8001", timeout_seconds=5.0)
        self.check_calls: list[str] = []
        self.redeem_calls: list[dict[str, Any]] = []
        self.create_invite_calls: list[dict[str, Any]] = []
        self.next_check = (
            200,
            {"valid": True, "invited_email": "pilot@example.org", "expires_at": "2099-01-01T00:00:00Z"},
        )
        self.next_redeem = (
            200,
            {"ok": True, "email": "pilot01@vatroc.net", "forward_email": "pilot@example.org"},
        )
        self.next_create_invite = (
            200,
            {
                "ok": True,
                "invite_id": "inv_0123456789abcdef",
                "invite_url": "https://invite.vatroc.net/mail/invite/tok_created_1week_abc",
                "invited_email": "",
                "expires_at": "2099-01-08T00:00:00.000000Z",
            },
        )

    def check(self, token: str) -> tuple[int, dict[str, Any]]:
        self.check_calls.append(token)
        return self.next_check

    def redeem(
        self,
        *,
        token: str,
        username: str,
        forward_email: str,
        password: str,
    ) -> tuple[int, dict[str, Any]]:
        self.redeem_calls.append(
            {
                "token": token,
                "username": username,
                "forward_email": forward_email,
                "password": password,
            }
        )
        return self.next_redeem

    def create_invite(
        self,
        *,
        admin_username: str,
        admin_password: str,
        invited_email: str = "",
        ttl_hours: int = 168,
    ) -> tuple[int, dict[str, Any]]:
        self.create_invite_calls.append(
            {
                "admin_username": admin_username,
                "admin_password": admin_password,
                "invited_email": invited_email,
                "ttl_hours": ttl_hours,
            }
        )
        return self.next_create_invite


def _make_web_app(prov: RecordingProvisionerClient | None = None):
    cfg = WebConfig(
        mail_domain="vatroc.net",
        base_path="/mail",
        allowed_origins=("https://invite.vatroc.net",),
        provisioner_url="http://provisioner:8001",
        provisioner_timeout_seconds=5.0,
        web_csrf_secret="test-csrf-secret-value-0123456789abcdef",
        allow_forward_email_override=True,
    )
    stub = prov or RecordingProvisionerClient()
    app = create_web_app(cfg, stub)
    return cfg, stub, TestClient(app)


def test_security_headers_and_invite_form_rendering() -> None:
    cfg, stub, client = _make_web_app()
    token = "tok_valid_1234567890"
    resp = client.get(f"/mail/invite/{token}")
    assert resp.status_code == 200
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "no-store" in resp.headers["cache-control"]
    csp = resp.headers["content-security-policy"]
    assert "default-src 'none'" in csp
    assert "script-src 'self'" in csp
    assert "unsafe-inline" not in csp
    assert "unsafe-eval" not in csp
    assert "frame-ancestors 'none'" in csp
    assert "pilot@example.org" in resp.text
    assert "2099-01-01 00:00 UTC" in resp.text
    assert 'id="password-match-error"' in resp.text
    assert 'src="/mail/static/app.js"' in resp.text
    assert 'class="stepper"' in resp.text
    assert 'name="csrf_token"' in resp.text
    assert 'minlength="2"' in resp.text
    assert 'pattern="[a-z0-9](?:[a-z0-9]|[._-](?=[a-z0-9])){1,19}"' in resp.text

    js_resp = client.get("/mail/static/app.js")
    assert js_resp.status_code == 200
    assert "javascript" in js_resp.headers["content-type"]
    assert "Passwords do not match." in js_resp.text
    assert "navigator.clipboard" in js_resp.text
    assert "staged-wizard" in js_resp.text
    assert "data-copy-value" in js_resp.text


def test_autoescape_prevents_xss_in_error_and_form() -> None:
    cfg, stub, client = _make_web_app()
    token = "tok_xss_12345"
    csrf = compute_csrf_token(cfg.web_csrf_secret, token)
    xss_payload = '<script>alert("xss")</script>'

    resp = client.post(
        f"/mail/invite/{token}",
        headers={"Origin": "https://invite.vatroc.net"},
        data={
            "csrf_token": csrf,
            "username": xss_payload,
            "forward_email": "pilot@example.org",
            "password": "ValidPassword12345!",
            "password_confirm": "ValidPassword12345!",
        },
    )
    assert resp.status_code == 400
    assert xss_payload not in resp.text
    assert "&lt;script&gt;" in resp.text
    assert "ValidPassword12345!" not in resp.text


def test_csrf_rejects_bad_origin_and_bad_csrf_token() -> None:
    cfg, stub, client = _make_web_app()
    token = "tok_csrf_12345"
    csrf = compute_csrf_token(cfg.web_csrf_secret, token)

    # Wrong Origin header
    r1 = client.post(
        f"/mail/invite/{token}",
        headers={"Origin": "https://evil.attacker.example"},
        data={
            "csrf_token": csrf,
            "username": "pilot01",
            "forward_email": "pilot@example.org",
            "password": "ValidPassword12345!",
            "password_confirm": "ValidPassword12345!",
        },
    )
    assert r1.status_code == 403
    assert stub.redeem_calls == []

    # Missing/wrong CSRF token
    r2 = client.post(
        f"/mail/invite/{token}",
        headers={"Origin": "https://invite.vatroc.net"},
        data={
            "csrf_token": "forged-csrf-token",
            "username": "pilot01",
            "forward_email": "pilot@example.org",
            "password": "ValidPassword12345!",
            "password_confirm": "ValidPassword12345!",
        },
    )
    assert r2.status_code == 403
    assert stub.redeem_calls == []

    # Real browsers with Referrer-Policy: no-referrer send Origin: null on same-origin form POST:
    # must reject if cross-site or bad CSRF token, and succeed if same-origin + valid CSRF token.
    r3 = client.post(
        f"/mail/invite/{token}",
        headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"},
        data={
            "csrf_token": csrf,
            "username": "pilot01",
            "forward_email": "pilot@example.org",
            "password": "ValidPassword12345!",
            "password_confirm": "ValidPassword12345!",
        },
    )
    assert r3.status_code == 403
    assert stub.redeem_calls == []

    r4 = client.post(
        f"/mail/invite/{token}",
        headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
        data={
            "csrf_token": "forged-csrf-token",
            "username": "pilot01",
            "forward_email": "pilot@example.org",
            "password": "ValidPassword12345!",
            "password_confirm": "ValidPassword12345!",
        },
    )
    assert r4.status_code == 403
    assert stub.redeem_calls == []

    r5 = client.post(
        f"/mail/invite/{token}",
        headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
        data={
            "csrf_token": csrf,
            "username": "pilot01",
            "forward_email": "pilot@example.org",
            "password": "ValidPassword12345!",
            "password_confirm": "ValidPassword12345!",
        },
    )
    assert r5.status_code == 200
    assert len(stub.redeem_calls) == 1


def test_tampered_extra_fields_are_ignored_and_not_forwarded() -> None:
    cfg, stub, client = _make_web_app()
    token = "tok_tamper_12345"
    csrf = compute_csrf_token(cfg.web_csrf_secret, token)

    resp = client.post(
        f"/mail/invite/{token}",
        headers={"Origin": "https://invite.vatroc.net"},
        data={
            "csrf_token": csrf,
            "username": "pilot01",
            "forward_email": "pilot@example.org",
            "password": "ValidPassword12345!",
            "password_confirm": "ValidPassword12345!",
            # Tampered extra fields MUST have zero effect
            "group": "lldap_admin",
            "groups": "lldap_admin",
            "email": "admin@vatroc.net",
            "domain": "evil.example",
            "mail_domain": "evil.example",
            "is_admin": "true",
        },
    )
    assert resp.status_code == 200
    assert len(stub.redeem_calls) == 1
    assert set(stub.redeem_calls[0].keys()) == {"token", "username", "forward_email", "password"}
    assert stub.redeem_calls[0]["username"] == "pilot01"
    assert stub.redeem_calls[0]["forward_email"] == "pilot@example.org"
    assert "ValidPassword12345!" not in resp.text
    assert token not in resp.text
    # Staged post-signup Gmail & management guide checks
    assert 'class="staged-wizard"' in resp.text
    assert 'data-stage-panel="2"' in resp.text
    assert 'data-stage-panel="3"' in resp.text
    assert 'data-stage-panel="4"' in resp.text
    assert "mail.vatroc.net" in resp.text
    assert "465" in resp.text
    assert "pilot01@vatroc.net" in resp.text
    assert "https://dovecote.vatroc.net/" in resp.text
    assert 'data-copy-value="mail.vatroc.net"' in resp.text
    assert 'data-copy-value="pilot01@vatroc.net"' in resp.text


def test_web_logs_and_errors_never_leak_password_or_token(caplog: pytest.LogCaptureFixture) -> None:
    cfg, stub, client = _make_web_app()
    token = "tok_secret_no_log_987654321"
    secret_pw = "SuperSecretNoLogPw98765!"
    csrf = compute_csrf_token(cfg.web_csrf_secret, token)

    class TimeoutProv(RecordingProvisionerClient):
        def redeem(self, **kwargs):
            raise httpx.ReadTimeout("timeout")

    _, _, timeout_client = _make_web_app(TimeoutProv())
    with caplog.at_level(logging.DEBUG):
        resp = timeout_client.post(
            f"/mail/invite/{token}",
            headers={"Origin": "https://invite.vatroc.net"},
            data={
                "csrf_token": csrf,
                "username": "pilot02",
                "forward_email": "pilot@example.org",
                "password": secret_pw,
                "password_confirm": secret_pw,
            },
        )
    assert resp.status_code == 504
    assert secret_pw not in resp.text
    assert token not in resp.text
    assert secret_pw not in caplog.text
    assert token not in caplog.text


def test_web_config_has_zero_lldap_fields() -> None:
    field_names = set(WebConfig.__dataclass_fields__.keys())
    assert not any("lldap" in f.lower() for f in field_names)


def test_web_handles_non_json_provisioner_error_with_security_headers() -> None:
    class BadJsonProv(RecordingProvisionerClient):
        def check(self, token: str):
            raise ValueError("Expecting value: line 1 column 1 (char 0)")

    _, _, client = _make_web_app(BadJsonProv())
    resp = client.get("/mail/invite/tok_badjson_12345")
    assert resp.status_code == 503
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "no-store" in resp.headers["cache-control"]
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    assert "tok_badjson_12345" not in resp.text
    assert 'class="staged-wizard"' not in resp.text


@pytest.mark.parametrize("reason", ["expired", "used", "revoked", "invalid"])
def test_revisiting_expired_or_used_invite_shows_followup_setup_guide(reason: str) -> None:
    stub = RecordingProvisionerClient()
    stub.next_check = (400, {"valid": False, "reason": reason})
    _, _, client = _make_web_app(stub)

    token = f"tok_{reason}_revisit_98765"
    resp = client.get(f"/mail/invite/{token}")
    assert resp.status_code == 400
    assert resp.headers["referrer-policy"] == "no-referrer"
    assert "no-store" in resp.headers["cache-control"]
    assert "default-src 'none'" in resp.headers["content-security-policy"]
    assert "Invitation Unavailable" in resp.text
    assert "This invitation link is invalid, expired, or has already been used." in resp.text
    # No registration form or leaked token on unavailable invite
    assert "<form" not in resp.text
    assert 'name="csrf_token"' not in resp.text
    assert token not in resp.text
    # Follow-up setup guide (Steps 2-4) is shown with generic placeholder
    assert 'class="staged-wizard"' in resp.text
    assert 'data-stage-panel="2"' in resp.text
    assert 'data-stage-panel="3"' in resp.text
    assert 'data-stage-panel="4"' in resp.text
    assert "mail.vatroc.net" in resp.text
    assert "465" in resp.text
    assert "https://dovecote.vatroc.net/" in resp.text
    assert 'data-copy-value="mail.vatroc.net"' in resp.text
    assert 'data-copy-value="@vatroc.net"' in resp.text
    assert "&lt;你的帳號&gt;@vatroc.net" in resp.text


def test_create_new_email_page_csrf_and_1week_invite_flow() -> None:
    import re

    cfg, stub, client = _make_web_app()

    # GET /create/new-email sets CSRF cookie + form token and security headers
    get_resp = client.get("/create/new-email")
    assert get_resp.status_code == 200
    assert get_resp.headers["referrer-policy"] == "no-referrer"
    assert "no-store" in get_resp.headers["cache-control"]
    assert "default-src 'none'" in get_resp.headers["content-security-policy"]

    csrf_match = re.search(r'name="csrf_token"\s+value="([^"]+)"', get_resp.text)
    assert csrf_match is not None
    csrf_val = csrf_match.group(1)

    # POST with cross-site Sec-Fetch-Site rejected (403)
    bad_site = client.post(
        "/create/new-email",
        headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"},
        data={
            "csrf_token": csrf_val,
            "admin_username": "admin",
            "admin_password": "AdminSecretPassword123!",
            "invited_email": "",
        },
    )
    assert bad_site.status_code == 403
    assert stub.create_invite_calls == []

    # POST with forged CSRF token rejected (403)
    bad_csrf = client.post(
        "/create/new-email",
        headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
        data={
            "csrf_token": "forged",
            "admin_username": "admin",
            "admin_password": "AdminSecretPassword123!",
            "invited_email": "",
        },
    )
    assert bad_csrf.status_code == 403
    assert stub.create_invite_calls == []

    # Valid POST with Origin: null + same-origin + optional empty email creates 168h (7-day) invite
    secret_admin_pw = "AdminSecretPassword123!"
    ok_resp = client.post(
        "/create/new-email",
        headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"},
        data={
            "csrf_token": csrf_val,
            "admin_username": "admin",
            "admin_password": secret_admin_pw,
            "invited_email": "",
            "ttl_hours": "99999",  # tampered TTL must be ignored; fixed to 168h
        },
    )
    assert ok_resp.status_code == 200
    assert "https://invite.vatroc.net/mail/invite/tok_created_1week_abc" in ok_resp.text
    assert 'id="copy-invite-btn"' in ok_resp.text
    assert secret_admin_pw not in ok_resp.text
    assert len(stub.create_invite_calls) == 1
    assert stub.create_invite_calls[0]["ttl_hours"] == 168
    assert stub.create_invite_calls[0]["invited_email"] == ""
