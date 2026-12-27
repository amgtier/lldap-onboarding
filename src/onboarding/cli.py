"""Admin CLI executed inside the provisioner container.

Commands:
- create-invite <email> [--ttl-hours 48]
- list-invites
- revoke-invite <id>
- reset-invite <id>            (recover stuck `claimed` invite -> `unused`)
- mark-used <id> <username>    (finalize stuck `claimed` invite -> `used`)
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Mapping, Sequence

from onboarding.db import InviteDB
from onboarding.validation import ValidationError, validate_forward_email, validate_username


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="onboarding-cli",
        description="Admin CLI for LLDAP onboarding invites (run inside provisioner container).",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_create = sub.add_parser("create-invite", help="Create a one-time onboarding invite link.")
    p_create.add_argument(
        "email",
        nargs="?",
        default="",
        help="Optional invited user's external email address (pre-fills forwarding email).",
    )
    p_create.add_argument(
        "--ttl-hours",
        type=int,
        default=48,
        help="Invite validity in hours (default: 48).",
    )

    sub.add_parser("list-invites", help="List invites and their statuses.")

    p_revoke = sub.add_parser("revoke-invite", help="Revoke an unused invite by ID.")
    p_revoke.add_argument("invite_id", help="Invite ID (e.g. inv_...).")

    p_reset = sub.add_parser(
        "reset-invite",
        help="Reset a stuck `claimed` invite back to `unused` after verifying no LLDAP residue.",
    )
    p_reset.add_argument("invite_id", help="Invite ID (e.g. inv_...).")

    p_mark = sub.add_parser(
        "mark-used",
        help="Finalize a stuck `claimed` invite as `used` after verifying account exists.",
    )
    p_mark.add_argument("invite_id", help="Invite ID (e.g. inv_...).")
    p_mark.add_argument("username", help="Created LLDAP username.")

    return parser


def run_cli(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> int:
    environ = os.environ if env is None else env
    db_path = environ.get("PROVISIONER_DB_PATH", "/data/invites.db").strip()
    invite_base_url = environ.get(
        "INVITE_BASE_URL", "https://invite.vatroc.net/mail"
    ).strip().rstrip("/")
    mail_domain = environ.get("MAIL_DOMAIN", "vatroc.net").strip().lower()

    parser = _build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code) if isinstance(exc.code, int) else 1

    db = InviteDB(db_path)

    if args.command == "create-invite":
        raw_email = (args.email or "").strip()
        clean_email = ""
        if raw_email:
            try:
                clean_email = validate_forward_email(raw_email, mail_domain=mail_domain)
            except ValidationError as exc:
                print(f"Error: {exc.message}", file=sys.stderr)
                return 2
        if args.ttl_hours <= 0:
            print("Error: --ttl-hours must be a positive integer.", file=sys.stderr)
            return 2
        record, raw_token = db.create_invite(clean_email, ttl_hours=args.ttl_hours)
        url = f"{invite_base_url}/invite/{raw_token}"
        print(f"Invite ID:  {record.id}")
        print(f"Email:      {record.invited_email or '(not pre-filled)'}")
        print(f"Expires:    {record.expires_at}")
        print(f"Invite URL: {url}")
        return 0

    if args.command == "list-invites":
        invites = db.list_invites()
        if not invites:
            print("No invites found.")
            return 0
        header = f"{'ID':<22} {'STATUS':<9} {'EMAIL':<30} {'USERNAME':<16} {'EXPIRES':<28} {'LAST_ERROR'}"
        print(header)
        print("-" * len(header))
        for inv in invites:
            print(
                f"{inv.id:<22} {inv.status.value:<9} {(inv.invited_email or '-'):<30} "
                f"{(inv.created_username or '-'):<16} {inv.expires_at:<28} {inv.last_error or '-'}"
            )
        return 0

    if args.command == "revoke-invite":
        try:
            rec = db.revoke_invite(args.invite_id)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Revoked invite {rec.id} ({rec.invited_email}).")
        return 0

    if args.command == "reset-invite":
        try:
            rec = db.reset_invite(args.invite_id)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Reset invite {rec.id} from claimed back to unused.")
        return 0

    if args.command == "mark-used":
        try:
            clean_user = validate_username(args.username)
            rec = db.admin_mark_used(args.invite_id, clean_user)
        except (ValidationError, ValueError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        print(f"Marked invite {rec.id} as used (username={rec.created_username}).")
        return 0

    return 1


def main() -> None:
    sys.exit(run_cli())


if __name__ == "__main__":
    main()
