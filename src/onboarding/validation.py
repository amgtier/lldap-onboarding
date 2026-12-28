"""Input validation rules enforced by provisioner (and mirrored for pre-check in web)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

# Username regex: 2-20 lowercase ASCII chars, starting/ending alphanumeric, no consecutive separators (ASCII-only to prevent Unicode digit bypass)
USERNAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9]|[._-](?=[a-z0-9])){1,19}", re.ASCII)

# Strict single-address email regex (ASCII only, no whitespace/commas/newlines/brackets)
SINGLE_EMAIL_RE = re.compile(
    r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+"
    r"(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+",
    re.ASCII,
)

BUILTIN_RESERVED_USERNAMES: frozenset[str] = frozenset(
    {
        "admin",
        "root",
        "postmaster",
        "abuse",
        "noreply",
        "bind_user",
        "onboarding_bot",
        "hostmaster",
        "webmaster",
        "mail",
        "support",
        "security",
    }
)

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 128


class ValidationError(ValueError):
    """Raised when user-supplied onboarding input fails validation."""

    def __init__(self, field: str, message: str) -> None:
        self.field = field
        self.message = message
        super().__init__(f"{field}: {message}")


def load_reserved_from_alias_file(alias_file: str | Path, mail_domain: str) -> set[str]:
    """Parse local parts for `mail_domain` from a Postfix virtual/aliases map file."""
    path = Path(alias_file)
    if not path.is_file():
        return set()
    domain_suffix = f"@{mail_domain.lower()}"
    reserved: set[str] = set()
    for raw_line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        first_col = line.split()[0].rstrip(":").lower()
        if first_col.endswith(domain_suffix):
            local = first_col[: -len(domain_suffix)]
            if local:
                reserved.add(local)
    return reserved


def validate_username(
    username: str,
    *,
    extra_reserved: Iterable[str] = (),
) -> str:
    if not isinstance(username, str) or not USERNAME_RE.fullmatch(username):
        raise ValidationError(
            "username",
            "Username must be 2-20 lowercase ASCII characters (a-z, 0-9, ., _, -), "
            "starting/ending with alphanumeric and without consecutive separators.",
        )

    reserved = set(BUILTIN_RESERVED_USERNAMES)
    reserved.update(name.strip().lower() for name in extra_reserved if name.strip())
    if username.lower() in reserved:
        raise ValidationError("username", "This username is reserved and cannot be registered.")

    return username


def validate_forward_email(forward_email: str, *, mail_domain: str = "vatroc.net") -> str:
    if not isinstance(forward_email, str) or not forward_email:
        raise ValidationError("forward_email", "Forwarding email is required.")

    if len(forward_email) > 254:
        raise ValidationError("forward_email", "Forwarding email is too long.")

    # Explicitly reject newlines, commas, semicolons, whitespace, null bytes, and control chars
    for ch in forward_email:
        if ch in {"\r", "\n", ",", ";", "\x00"} or ch.isspace() or ord(ch) < 32 or ord(ch) == 127:
            raise ValidationError(
                "forward_email",
                "Forwarding email must be a single valid email address without commas or line breaks.",
            )

    if not SINGLE_EMAIL_RE.fullmatch(forward_email):
        raise ValidationError("forward_email", "Forwarding email must be a single valid email address.")

    local, _, domain = forward_email.rpartition("@")
    if len(local) > 64 or not domain:
        raise ValidationError("forward_email", "Forwarding email format is invalid.")

    if domain.lower() == mail_domain.lower():
        raise ValidationError(
            "forward_email",
            f"Forwarding email cannot use @{mail_domain}.",
        )

    return forward_email


def validate_password(password: str, username: str) -> None:
    """Validate password without ever echoing the password in exceptions."""
    if not isinstance(password, str):
        raise ValidationError("password", "Password is required.")

    if "\x00" in password:
        raise ValidationError("password", "Password contains invalid characters.")

    if len(password) < MIN_PASSWORD_LENGTH:
        raise ValidationError(
            "password",
            f"Password must be at least {MIN_PASSWORD_LENGTH} characters long.",
        )

    if len(password) > MAX_PASSWORD_LENGTH:
        raise ValidationError(
            "password",
            f"Password must be at most {MAX_PASSWORD_LENGTH} characters long.",
        )

    if username and password.lower() == username.lower():
        raise ValidationError("password", "Password must not be the same as the username.")
