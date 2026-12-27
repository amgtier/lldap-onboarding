"""Environment-driven configuration strictly split between provisioner and web."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(item.strip() for item in raw.split(",") if item.strip())


def validate_configured_groups(groups: tuple[str, ...]) -> None:
    for group in groups:
        if group.lower().startswith("lldap_"):
            raise ValueError(f"Forbidden built-in LLDAP group in configuration: {group!r}")


@dataclass(frozen=True)
class ProvisionerConfig:
    mail_domain: str = "vatroc.net"
    invite_base_url: str = "https://invite.vatroc.net/mail"
    db_path: str = "/data/invites.db"
    lldap_http_url: str = "http://lldap:17170"
    lldap_ldap_url: str = "ldap://lldap:3890"
    lldap_base_dn: str = "dc=vatroc,dc=net"
    lldap_users_dn: str = "ou=people,dc=vatroc,dc=net"
    lldap_ldap_use_tls: bool = False
    lldap_bot_username: str = "onboarding_bot"
    lldap_bot_password: str = field(default="", repr=False)
    lldap_mail_forward_attr: str = "mailForward"
    lldap_default_groups: tuple[str, ...] = ()
    extra_reserved_usernames: tuple[str, ...] = ()
    mailserver_aliases_file: str | None = None
    allow_forward_email_override: bool = True
    lldap_timeout_seconds: float = 10.0
    internal_auth_token: str = field(default="", repr=False)
    host: str = "0.0.0.0"
    port: int = 8001

    def __post_init__(self) -> None:
        validate_configured_groups(self.lldap_default_groups)
        if not self.lldap_bot_password:
            raise ValueError("LLDAP_BOT_PASSWORD must be configured for provisioner")
        if self.lldap_timeout_seconds <= 0:
            raise ValueError("LLDAP_TIMEOUT_SECONDS must be positive")
        if self.mailserver_aliases_file and not Path(self.mailserver_aliases_file).is_file():
            raise ValueError(
                f"MAILSERVER_ALIASES_FILE is configured but not readable: {self.mailserver_aliases_file!r}"
            )

    @classmethod
    def from_env(cls) -> ProvisionerConfig:
        aliases_file = os.environ.get("MAILSERVER_ALIASES_FILE", "").strip() or None
        return cls(
            mail_domain=os.environ.get("MAIL_DOMAIN", "vatroc.net").strip().lower(),
            invite_base_url=os.environ.get(
                "INVITE_BASE_URL", "https://invite.vatroc.net/mail"
            ).strip().rstrip("/"),
            db_path=os.environ.get("PROVISIONER_DB_PATH", "/data/invites.db").strip(),
            lldap_http_url=os.environ.get("LLDAP_HTTP_URL", "http://lldap:17170").strip().rstrip("/"),
            lldap_ldap_url=os.environ.get("LLDAP_LDAP_URL", "ldap://lldap:3890").strip(),
            lldap_base_dn=os.environ.get("LLDAP_BASE_DN", "dc=vatroc,dc=net").strip(),
            lldap_users_dn=os.environ.get("LLDAP_USERS_DN", "ou=people,dc=vatroc,dc=net").strip(),
            lldap_ldap_use_tls=_parse_bool(os.environ.get("LLDAP_LDAP_USE_TLS"), False),
            lldap_bot_username=os.environ.get("LLDAP_BOT_USERNAME", "onboarding_bot").strip(),
            lldap_bot_password=os.environ.get("LLDAP_BOT_PASSWORD", ""),
            lldap_mail_forward_attr=os.environ.get("LLDAP_MAIL_FORWARD_ATTR", "mailForward").strip(),
            lldap_default_groups=_parse_csv(os.environ.get("LLDAP_DEFAULT_GROUPS")),
            extra_reserved_usernames=tuple(
                u.lower() for u in _parse_csv(os.environ.get("EXTRA_RESERVED_USERNAMES"))
            ),
            mailserver_aliases_file=aliases_file,
            allow_forward_email_override=_parse_bool(
                os.environ.get("ALLOW_FORWARD_EMAIL_OVERRIDE"), True
            ),
            lldap_timeout_seconds=float(os.environ.get("LLDAP_TIMEOUT_SECONDS", "10")),
            internal_auth_token=os.environ.get("PROVISIONER_INTERNAL_TOKEN", "").strip(),
            host=os.environ.get("PROVISIONER_HOST", "0.0.0.0").strip(),
            port=int(os.environ.get("PROVISIONER_PORT", "8001")),
        )


@dataclass(frozen=True)
class WebConfig:
    """Web service config: intentionally holds ZERO LLDAP credentials or endpoints."""

    mail_domain: str = "vatroc.net"
    base_path: str = "/mail"
    allowed_origins: tuple[str, ...] = ("https://invite.vatroc.net",)
    provisioner_url: str = "http://provisioner:8001"
    provisioner_timeout_seconds: float = 10.0
    provisioner_internal_token: str = field(default="", repr=False)
    web_csrf_secret: str = field(default="", repr=False)
    allow_forward_email_override: bool = True
    smtp_host: str = "mail.vatroc.net"
    account_portal_url: str = "https://dovecote.vatroc.net/"
    host: str = "0.0.0.0"
    port: int = 8000

    def __post_init__(self) -> None:
        if not self.web_csrf_secret or len(self.web_csrf_secret) < 16:
            raise ValueError("WEB_CSRF_SECRET must be at least 16 characters")
        if self.provisioner_timeout_seconds <= 0:
            raise ValueError("PROVISIONER_TIMEOUT_SECONDS must be positive")

    @classmethod
    def from_env(cls) -> WebConfig:
        base_path = os.environ.get("BASE_PATH", "/mail").strip()
        if base_path and not base_path.startswith("/"):
            base_path = "/" + base_path
        base_path = base_path.rstrip("/")
        origins = tuple(
            o.rstrip("/").lower()
            for o in _parse_csv(os.environ.get("ALLOWED_ORIGINS", "https://invite.vatroc.net"))
        )
        mail_domain = os.environ.get("MAIL_DOMAIN", "vatroc.net").strip().lower()
        return cls(
            mail_domain=mail_domain,
            base_path=base_path,
            allowed_origins=origins,
            provisioner_url=os.environ.get("PROVISIONER_URL", "http://provisioner:8001").strip().rstrip("/"),
            provisioner_timeout_seconds=float(os.environ.get("PROVISIONER_TIMEOUT_SECONDS", "10")),
            provisioner_internal_token=os.environ.get("PROVISIONER_INTERNAL_TOKEN", "").strip(),
            web_csrf_secret=os.environ.get("WEB_CSRF_SECRET", ""),
            allow_forward_email_override=_parse_bool(
                os.environ.get("ALLOW_FORWARD_EMAIL_OVERRIDE"), True
            ),
            smtp_host=os.environ.get("SMTP_HOST", f"mail.{mail_domain}").strip(),
            account_portal_url=os.environ.get(
                "ACCOUNT_PORTAL_URL", f"https://dovecote.{mail_domain}/"
            ).strip(),
            host=os.environ.get("WEB_HOST", "0.0.0.0").strip(),
            port=int(os.environ.get("WEB_PORT", "8000")),
        )
