"""Public-facing onboarding web service.

Security boundaries (spec Sections 2 & 4, Implementation Notes 3 & 5):
- Holds ZERO LLDAP credentials and is never attached to the lldap network.
- Talks to provisioner exclusively over internal HTTP with timeout.
- Adds strict CSP, Referrer-Policy: no-referrer, Cache-Control: no-store.
- Enforces CSRF protection (Origin/Referer check + HMAC token bound to invite token).
- Strips any extra/tampered form fields (groups, email, domain, etc.).
- Redacts password and token from all errors, 422 handlers, and logs (uvicorn access_log=False).
- Keeps Jinja2 autoescape enabled.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx
import uvicorn
from fastapi import FastAPI, Form, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, PlainTextResponse
from jinja2 import Environment, FileSystemLoader, select_autoescape

from onboarding.config import WebConfig
from onboarding.validation import (
    ValidationError,
    validate_forward_email,
    validate_password,
    validate_username,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)
logger = logging.getLogger("onboarding.web")

_PACKAGE_DIR = Path(__file__).resolve().parent
_TEMPLATES_DIR = _PACKAGE_DIR / "templates"
_STATIC_CSS_PATH = _PACKAGE_DIR / "static" / "style.css"
_STATIC_JS_PATH = _PACKAGE_DIR / "static" / "app.js"

_STRICT_CSP = (
    "default-src 'none'; "
    "style-src 'self'; "
    "script-src 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'"
)


def compute_csrf_token(secret: str, invite_token: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        f"onboarding-csrf:{invite_token}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_csrf_token(secret: str, invite_token: str, candidate: str) -> bool:
    if not candidate or not invite_token:
        return False
    expected = compute_csrf_token(secret, invite_token)
    return hmac.compare_digest(expected, candidate)


_CREATE_CSRF_COOKIE = "onboarding_create_csrf"
_CREATE_CSRF_TTL_SECONDS = 3600
_CREATE_INVITE_TTL_HOURS = 168  # Fixed 7-day expiry for /create/new-email


def issue_create_csrf(secret: str, *, now: int | None = None) -> tuple[str, str]:
    ts = int(time.time()) if now is None else int(now)
    nonce = secrets.token_urlsafe(16)
    sig = hmac.new(
        secret.encode("utf-8"),
        f"create-invite-csrf:{ts}:{nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return nonce, f"{ts}.{nonce}.{sig}"


def verify_create_csrf(
    secret: str,
    cookie_nonce: str,
    form_token: str,
    *,
    now: int | None = None,
) -> bool:
    if not cookie_nonce or not form_token:
        return False
    parts = form_token.split(".")
    if len(parts) != 3:
        return False
    ts_str, nonce, sig = parts
    if not hmac.compare_digest(cookie_nonce, nonce):
        return False
    try:
        ts = int(ts_str)
    except ValueError:
        return False
    current = int(time.time()) if now is None else int(now)
    if ts > current + 60 or (current - ts) > _CREATE_CSRF_TTL_SECONDS:
        return False
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        f"create-invite-csrf:{ts}:{nonce}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(expected_sig, sig)


def _extract_origin(url_value: str) -> str | None:
    parsed = urlparse(url_value.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return None
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


def verify_request_origin(request: Request, allowed_origins: tuple[str, ...]) -> bool:
    """Verify Origin/Referer/Sec-Fetch-Site against ALLOWED_ORIGINS.

    Note: Browsers send `Origin: null` on same-origin HTML form POSTs when the
    document sets `Referrer-Policy: no-referrer` (per Fetch spec). In that case,
    reject explicit cross-site requests via `Sec-Fetch-Site` and rely on the
    mandatory invite-bound HMAC `csrf_token` verification.
    """
    if not allowed_origins:
        return False

    sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        return False

    origin = (request.headers.get("origin") or "").strip()
    if origin and origin.lower() != "null":
        extracted = _extract_origin(origin)
        return extracted is not None and extracted in allowed_origins

    referer = (request.headers.get("referer") or "").strip()
    if referer:
        extracted = _extract_origin(referer)
        return extracted is not None and extracted in allowed_origins

    # Origin is absent or "null" (normal under Referrer-Policy: no-referrer) and
    # Sec-Fetch-Site is not cross-site; caller still enforces HMAC csrf_token.
    return True


def _format_expiry_utc(raw: str | None) -> str:
    if not raw:
        return ""
    try:
        dt = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        return str(raw)


def _apply_security_headers(response: Response) -> Response:
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Content-Security-Policy"] = _STRICT_CSP
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


class ProvisionerHTTPClient:
    """HTTP client from web -> provisioner over internal network with strict timeout."""

    def __init__(
        self,
        base_url: str,
        timeout_seconds: float = 10.0,
        internal_auth_token: str = "",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = float(timeout_seconds)
        self._internal_auth_token = internal_auth_token
        self._transport = transport

    def _client(self) -> httpx.Client:
        headers = {}
        if self._internal_auth_token:
            headers["Authorization"] = f"Bearer {self._internal_auth_token}"
        return httpx.Client(
            base_url=self._base_url,
            timeout=self._timeout,
            headers=headers,
            transport=self._transport,
        )

    def check(self, token: str) -> tuple[int, dict[str, Any]]:
        with self._client() as client:
            resp = client.post("/internal/check", json={"token": token})
            return resp.status_code, resp.json()

    def create_invite(
        self,
        *,
        admin_username: str,
        admin_password: str,
        invited_email: str = "",
        ttl_hours: int = _CREATE_INVITE_TTL_HOURS,
    ) -> tuple[int, dict[str, Any]]:
        with self._client() as client:
            resp = client.post(
                "/internal/create-invite",
                json={
                    "admin_username": admin_username,
                    "admin_password": admin_password,
                    "invited_email": invited_email,
                    "ttl_hours": ttl_hours,
                },
            )
            return resp.status_code, resp.json()

    def redeem(
        self,
        *,
        token: str,
        username: str,
        forward_email: str,
        password: str,
    ) -> tuple[int, dict[str, Any]]:
        # Explicitly forward ONLY the 4 permitted fields; never forward extra fields
        with self._client() as client:
            resp = client.post(
                "/internal/redeem",
                json={
                    "token": token,
                    "username": username,
                    "forward_email": forward_email,
                    "password": password,
                },
            )
            return resp.status_code, resp.json()

    def create_invite(
        self,
        *,
        admin_username: str,
        admin_password: str,
        invited_email: str = "",
        ttl_hours: int = _CREATE_INVITE_TTL_HOURS,
    ) -> tuple[int, dict[str, Any]]:
        with self._client() as client:
            resp = client.post(
                "/internal/create-invite",
                json={
                    "admin_username": admin_username,
                    "admin_password": admin_password,
                    "invited_email": invited_email,
                    "ttl_hours": ttl_hours,
                },
            )
            return resp.status_code, resp.json()


def create_web_app(
    config: WebConfig | None = None,
    provisioner_client: ProvisionerHTTPClient | None = None,
) -> FastAPI:
    cfg = config or WebConfig.from_env()
    prov = provisioner_client or ProvisionerHTTPClient(
        base_url=cfg.provisioner_url,
        timeout_seconds=cfg.provisioner_timeout_seconds,
        internal_auth_token=cfg.provisioner_internal_token,
    )

    jinja = Environment(
        loader=FileSystemLoader(str(_TEMPLATES_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )
    static_css = _STATIC_CSS_PATH.read_text(encoding="utf-8")
    static_js = _STATIC_JS_PATH.read_text(encoding="utf-8")

    app = FastAPI(title="Onboarding Web", docs_url=None, redoc_url=None, openapi_url=None)

    def render(template_name: str, status_code: int = 200, **ctx: Any) -> HTMLResponse:
        tmpl = jinja.get_template(template_name)
        html = tmpl.render(
            base_path=cfg.base_path,
            mail_domain=cfg.mail_domain,
            allow_forward_email_override=cfg.allow_forward_email_override,
            smtp_host=cfg.smtp_host,
            account_portal_url=cfg.account_portal_url,
            **ctx,
        )
        return HTMLResponse(content=html, status_code=status_code)

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        return _apply_security_headers(response)

    @app.exception_handler(RequestValidationError)
    async def redacted_422_handler(
        request: Request,
        exc: RequestValidationError,
    ) -> HTMLResponse:
        # Never echo form/body input (may contain password or token)
        return _apply_security_headers(
            render(
                "error.html",
                status_code=422,
                heading="Invalid Submission",
                error_message="Some required form fields were missing or invalid.",
            )
        )

    @app.exception_handler(Exception)
    async def sanitized_500_handler(
        request: Request,
        exc: Exception,
    ) -> HTMLResponse:
        logger.error("Unhandled internal error in web service")
        return _apply_security_headers(
            render(
                "error.html",
                status_code=500,
                heading="Internal Error",
                error_message="An unexpected error occurred. Please try again or contact an administrator.",
            )
        )

    base = cfg.base_path

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get(f"{base}/static/style.css")
    def stylesheet() -> PlainTextResponse:
        return PlainTextResponse(content=static_css, media_type="text/css; charset=utf-8")

    @app.get(f"{base}/static/app.js")
    def script_asset() -> PlainTextResponse:
        return PlainTextResponse(content=static_js, media_type="application/javascript; charset=utf-8")

    @app.get(f"{base}/invite/{{token}}", response_class=HTMLResponse)
    def show_invite_form(token: str) -> HTMLResponse:
        try:
            status_code, data = prov.check(token)
        except (httpx.HTTPError, ValueError):
            logger.error("Provisioner unreachable or returned invalid response during invite check")
            return render(
                "error.html",
                status_code=503,
                heading="Service Temporarily Unavailable",
                error_message="The provisioning service is temporarily unavailable. Please try again shortly.",
            )

        if status_code != 200 or not data.get("valid"):
            return render(
                "error.html",
                status_code=400,
                heading="Invitation Unavailable",
                error_message="This invitation link is invalid, expired, or has already been used.",
                show_setup_guide=True,
            )

        return render(
            "invite.html",
            status_code=200,
            form_action=f"{base}/invite/{token}",
            csrf_token=compute_csrf_token(cfg.web_csrf_secret, token),
            username="",
            forward_email=str(data.get("invited_email") or ""),
            expires_at=_format_expiry_utc(data.get("expires_at")),
            error_message=None,
        )

    @app.post(f"{base}/invite/{{token}}", response_class=HTMLResponse)
    def submit_invite_form(
        request: Request,
        token: str,
        csrf_token: str = Form(default=""),
        username: str = Form(default=""),
        forward_email: str = Form(default=""),
        password: str = Form(default=""),
        password_confirm: str = Form(default=""),
    ) -> HTMLResponse:
        # Step 1: CSRF verification (Origin/Referer/Sec-Fetch-Site + token-bound HMAC)
        origin_ok = verify_request_origin(request, cfg.allowed_origins)
        csrf_ok = verify_csrf_token(cfg.web_csrf_secret, token, csrf_token)
        if not origin_ok or not csrf_ok:
            logger.warning(
                "Rejected invite form POST (origin_ok=%s csrf_ok=%s sec_fetch_site=%s)",
                origin_ok,
                csrf_ok,
                request.headers.get("sec-fetch-site", "absent"),
            )
            return render(
                "error.html",
                status_code=403,
                heading="Request Rejected",
                error_message="Security verification failed. Please reload your invitation link and try again.",
            )

        def form_error(message: str, code: int = 400) -> HTMLResponse:
            expires_display = ""
            try:
                chk_code, chk_data = prov.check(token)
                if chk_code == 200 and chk_data.get("valid"):
                    expires_display = _format_expiry_utc(chk_data.get("expires_at"))
            except Exception:
                pass
            return render(
                "invite.html",
                status_code=code,
                form_action=f"{base}/invite/{token}",
                csrf_token=compute_csrf_token(cfg.web_csrf_secret, token),
                username=username,
                forward_email=forward_email,
                expires_at=expires_display,
                error_message=message,
            )

        # Step 2: Preliminary input check (provisioner remains source of truth)
        if password != password_confirm:
            return form_error("Passwords do not match.")

        try:
            validate_username(username)
            validate_forward_email(forward_email, mail_domain=cfg.mail_domain)
            validate_password(password, username)
        except ValidationError as exc:
            return form_error(exc.message)

        # Step 3: Call provisioner with ONLY the 4 allowed fields (extra tampered fields discarded)
        try:
            status_code, data = prov.redeem(
                token=token,
                username=username,
                forward_email=forward_email,
                password=password,
            )
        except httpx.TimeoutException:
            logger.error("Provisioner timed out during redeem")
            return render(
                "error.html",
                status_code=504,
                heading="Request Timed Out",
                error_message="Account creation timed out. Please contact an administrator before retrying.",
            )
        except (httpx.HTTPError, ValueError):
            logger.error("Provisioner transport or response error during redeem")
            return render(
                "error.html",
                status_code=503,
                heading="Service Temporarily Unavailable",
                error_message="The provisioning service is temporarily unavailable. Please try again shortly.",
            )

        if status_code == 200 and data.get("ok"):
            return render(
                "success.html",
                status_code=200,
                email=str(data.get("email") or ""),
                forward_email=str(data.get("forward_email") or ""),
            )

        err_code = str(data.get("error_code") or "")
        err_msg = str(data.get("message") or "Unable to complete registration.")
        retryable_codes = {
            "user_already_exists",
            "password_policy_rejected",
            "invalid_username",
            "invalid_forward_email",
            "invalid_password",
            "forward_email_mismatch",
            "directory_error",
            "password_set_failed",
        }
        if err_code in retryable_codes:
            return form_error(err_msg, code=status_code)

        return render(
            "error.html",
            status_code=status_code if status_code >= 400 else 400,
            heading="Invitation Unavailable",
            error_message=err_msg,
            show_setup_guide=err_code in {
                "token_used",
                "token_expired",
                "token_invalid",
                "token_revoked",
                "token_claimed",
            },
        )

    def _is_https_request(request: Request) -> bool:
        return (
            request.url.scheme == "https"
            or (request.headers.get("x-forwarded-proto") or "").split(",")[0].strip().lower() == "https"
        )

    def _render_create_form(
        request: Request,
        *,
        status_code: int = 200,
        admin_username: str = "",
        invited_email: str = "",
        error_message: str | None = None,
    ) -> HTMLResponse:
        nonce, form_csrf = issue_create_csrf(cfg.web_csrf_secret)
        resp = render(
            "create_invite.html",
            status_code=status_code,
            csrf_token=form_csrf,
            admin_username=admin_username,
            invited_email=invited_email,
            error_message=error_message,
        )
        resp.set_cookie(
            key=_CREATE_CSRF_COOKIE,
            value=nonce,
            max_age=_CREATE_CSRF_TTL_SECONDS,
            path="/create/new-email",
            httponly=True,
            secure=_is_https_request(request),
            samesite="strict",
        )
        return resp

    @app.get("/create/new-email", response_class=HTMLResponse)
    def show_create_invite_form(request: Request) -> HTMLResponse:
        return _render_create_form(request, status_code=200)

    @app.post("/create/new-email", response_class=HTMLResponse)
    def submit_create_invite_form(
        request: Request,
        csrf_token: str = Form(default=""),
        admin_username: str = Form(default=""),
        admin_password: str = Form(default=""),
        invited_email: str = Form(default=""),
    ) -> HTMLResponse:
        cookie_nonce = request.cookies.get(_CREATE_CSRF_COOKIE, "")
        origin_ok = verify_request_origin(request, cfg.allowed_origins)
        csrf_ok = verify_create_csrf(cfg.web_csrf_secret, cookie_nonce, csrf_token)
        if not origin_ok or not csrf_ok:
            logger.warning(
                "Rejected create-invite POST (origin_ok=%s csrf_ok=%s sec_fetch_site=%s)",
                origin_ok,
                csrf_ok,
                request.headers.get("sec-fetch-site", "absent"),
            )
            return render(
                "error.html",
                status_code=403,
                heading="Request Rejected",
                error_message="Security verification failed. Please reload /create/new-email and try again.",
            )

        clean_admin = admin_username.strip()
        clean_email = invited_email.strip()

        if not clean_admin or not admin_password:
            return _render_create_form(
                request,
                status_code=400,
                admin_username=clean_admin,
                invited_email=clean_email,
                error_message="Administrator username and password are required.",
            )

        if clean_email:
            try:
                validate_forward_email(clean_email, mail_domain=cfg.mail_domain)
            except ValidationError as exc:
                return _render_create_form(
                    request,
                    status_code=400,
                    admin_username=clean_admin,
                    invited_email=clean_email,
                    error_message=exc.message,
                )

        try:
            status_code, data = prov.create_invite(
                admin_username=clean_admin,
                admin_password=admin_password,
                invited_email=clean_email,
                ttl_hours=_CREATE_INVITE_TTL_HOURS,
            )
        except httpx.TimeoutException:
            logger.error("Provisioner timed out during create-invite")
            return _render_create_form(
                request,
                status_code=504,
                admin_username=clean_admin,
                invited_email=clean_email,
                error_message="Request timed out while contacting the directory. Please try again.",
            )
        except (httpx.HTTPError, ValueError):
            logger.error("Provisioner transport or response error during create-invite")
            return _render_create_form(
                request,
                status_code=503,
                admin_username=clean_admin,
                invited_email=clean_email,
                error_message="The provisioning service is temporarily unavailable. Please try again shortly.",
            )

        if status_code == 200 and data.get("ok"):
            return render(
                "create_invite_result.html",
                status_code=200,
                invite_id=str(data.get("invite_id") or ""),
                invite_url=str(data.get("invite_url") or ""),
                invited_email=str(data.get("invited_email") or ""),
                expires_at=_format_expiry_utc(data.get("expires_at")),
            )

        err_msg = str(data.get("message") or "Unable to create invite link.")
        return _render_create_form(
            request,
            status_code=status_code if status_code >= 400 else 400,
            admin_username=clean_admin,
            invited_email=clean_email,
            error_message=err_msg,
        )

    return app


def main() -> None:
    cfg = WebConfig.from_env()
    app = create_web_app(cfg)
    uvicorn.run(
        app,
        host=cfg.host,
        port=cfg.port,
        access_log=False,
        log_level="info",
    )


if __name__ == "__main__":
    main()
