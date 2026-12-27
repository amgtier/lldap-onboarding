"""Core provisioner service exposing ONLY check(token) and redeem(...)."""

from __future__ import annotations

import logging
from dataclasses import dataclass

from onboarding.config import ProvisionerConfig
from onboarding.db import InviteDB
from onboarding.lldap_client import (
    CreatedUserHandle,
    LLDAPAmbiguousError,
    LLDAPClient,
    LLDAPError,
    LLDAPPasswordError,
    LLDAPTimeoutError,
    PasswordPolicyError,
    UserAlreadyExistsError,
)
from onboarding.validation import (
    ValidationError,
    load_reserved_from_alias_file,
    validate_forward_email,
    validate_password,
    validate_username,
)

logger = logging.getLogger("onboarding.provisioner")


@dataclass(frozen=True)
class CheckResponse:
    valid: bool
    status_code: int
    reason: str | None = None
    invited_email: str | None = None
    expires_at: str | None = None


@dataclass(frozen=True)
class RedeemResponse:
    ok: bool
    status_code: int
    error_code: str | None = None
    message: str | None = None
    email: str | None = None
    forward_email: str | None = None


@dataclass(frozen=True)
class CreateInviteResponse:
    ok: bool
    status_code: int
    error_code: str | None = None
    message: str | None = None
    invite_id: str | None = None
    invite_url: str | None = None
    invited_email: str | None = None
    expires_at: str | None = None


class ProvisionerService:
    """Implements the two permitted provisioner operations: check and redeem."""

    def __init__(
        self,
        config: ProvisionerConfig,
        db: InviteDB,
        lldap: LLDAPClient,
    ) -> None:
        self._cfg = config
        self._db = db
        self._lldap = lldap

    def _extra_reserved(self) -> set[str]:
        reserved = set(self._cfg.extra_reserved_usernames)
        if self._cfg.mailserver_aliases_file:
            reserved.update(
                load_reserved_from_alias_file(
                    self._cfg.mailserver_aliases_file,
                    self._cfg.mail_domain,
                )
            )
        return reserved

    def check(self, token: str) -> CheckResponse:
        res = self._db.check_token(token)
        if not res.valid:
            return CheckResponse(valid=False, status_code=400, reason=res.reason or "invalid")
        return CheckResponse(
            valid=True,
            status_code=200,
            invited_email=res.invited_email,
            expires_at=res.expires_at,
        )

    def create_invite_as_admin(
        self,
        admin_username: str,
        admin_password: str,
        *,
        invited_email: str = "",
        ttl_hours: int = 168,
    ) -> CreateInviteResponse:
        if ttl_hours <= 0 or ttl_hours > 168:
            return CreateInviteResponse(
                ok=False,
                status_code=400,
                error_code="invalid_ttl",
                message="Invite expiry must be between 1 and 168 hours.",
            )

        clean_email = (invited_email or "").strip()
        if clean_email:
            try:
                clean_email = validate_forward_email(
                    clean_email,
                    mail_domain=self._cfg.mail_domain,
                )
            except ValidationError as exc:
                return CreateInviteResponse(
                    ok=False,
                    status_code=400,
                    error_code="invalid_invited_email",
                    message=exc.message,
                )

        try:
            is_admin = self._lldap.verify_admin_credentials(admin_username, admin_password)
        except (LLDAPTimeoutError, LLDAPAmbiguousError):
            logger.error("Directory unavailable while verifying admin credentials")
            return CreateInviteResponse(
                ok=False,
                status_code=503,
                error_code="directory_unavailable",
                message="Directory service is temporarily unavailable. Please try again.",
            )
        except Exception:
            logger.error("Unexpected error while verifying admin credentials")
            return CreateInviteResponse(
                ok=False,
                status_code=503,
                error_code="directory_unavailable",
                message="Directory service is temporarily unavailable. Please try again.",
            )

        if not is_admin:
            return CreateInviteResponse(
                ok=False,
                status_code=403,
                error_code="admin_auth_failed",
                message="Invalid administrator credentials or insufficient permissions.",
            )

        record, raw_token = self._db.create_invite(clean_email, ttl_hours=ttl_hours)
        url = f"{self._cfg.invite_base_url.rstrip('/')}/invite/{raw_token}"
        logger.info("Admin created invite %s (ttl_hours=%d)", record.id, ttl_hours)
        return CreateInviteResponse(
            ok=True,
            status_code=200,
            invite_id=record.id,
            invite_url=url,
            invited_email=record.invited_email,
            expires_at=record.expires_at,
        )

    def redeem(
        self,
        token: str,
        username: str,
        forward_email: str,
        password: str,
    ) -> RedeemResponse:
        # Step 1: Validate all inputs BEFORE touching token (validation failure never consumes token)
        try:
            clean_username = validate_username(username, extra_reserved=self._extra_reserved())
            clean_forward = validate_forward_email(
                forward_email,
                mail_domain=self._cfg.mail_domain,
            )
            validate_password(password, clean_username)
        except ValidationError as exc:
            return RedeemResponse(
                ok=False,
                status_code=400,
                error_code=f"invalid_{exc.field}",
                message=exc.message,
            )

        if not self._cfg.allow_forward_email_override:
            precheck = self._db.check_token(token)
            if not precheck.valid:
                return RedeemResponse(
                    ok=False,
                    status_code=400,
                    error_code=f"token_{precheck.reason or 'invalid'}",
                    message="This invitation link is invalid, expired, or has already been used.",
                )
            if precheck.invited_email and clean_forward.lower() != precheck.invited_email.lower():
                return RedeemResponse(
                    ok=False,
                    status_code=400,
                    error_code="forward_email_mismatch",
                    message="Forwarding email must match the invited email address.",
                )

        # Step 2: Atomically claim token (unused -> claimed, non-expired, non-revoked)
        invite = self._db.claim_token(token)
        if invite is None:
            status_check = self._db.check_token(token)
            reason = status_check.reason or "invalid"
            return RedeemResponse(
                ok=False,
                status_code=400,
                error_code=f"token_{reason}",
                message="This invitation link is invalid, expired, or has already been used.",
            )

        target_email = f"{clean_username}@{self._cfg.mail_domain}"
        created_handle: CreatedUserHandle | None = None

        # Step 3: Create user in LLDAP via GraphQL variables
        try:
            created_handle = self._lldap.create_user(
                username=clean_username,
                email=target_email,
                forward_email=clean_forward,
            )
        except UserAlreadyExistsError:
            # Existing account MUST NOT be modified; release token back to unused
            self._db.release_claim(invite.id, error_note="user_already_exists")
            return RedeemResponse(
                ok=False,
                status_code=409,
                error_code="user_already_exists",
                message="That username is already taken. Please choose another username.",
            )
        except (LLDAPTimeoutError, LLDAPAmbiguousError):
            # Outcome unknown: keep token claimed for admin CLI review
            logger.error("Ambiguous/timeout error during createUser for invite %s", invite.id)
            self._db.record_claim_failure(invite.id, "create_user_ambiguous")
            return RedeemResponse(
                ok=False,
                status_code=503,
                error_code="provisioning_uncertain",
                message="Account creation timed out. Please contact an administrator.",
            )
        except LLDAPError:
            logger.error("LLDAP rejected createUser for invite %s", invite.id)
            self._db.release_claim(invite.id, error_note="create_user_failed")
            return RedeemResponse(
                ok=False,
                status_code=502,
                error_code="directory_error",
                message="Directory service error while creating account. Please try again.",
            )
        except Exception:
            logger.error("Unexpected error during createUser for invite %s", invite.id)
            self._db.record_claim_failure(invite.id, "create_user_unexpected")
            return RedeemResponse(
                ok=False,
                status_code=503,
                error_code="provisioning_uncertain",
                message="Unexpected error during account creation. Please contact an administrator.",
            )

        # Step 4: Optional server-configured groups + LDAP Password Modify
        try:
            if self._cfg.lldap_default_groups:
                self._lldap.add_user_to_groups(created_handle, self._cfg.lldap_default_groups)
            self._lldap.set_password(created_handle, password)
        except PasswordPolicyError:
            return self._rollback_after_create(
                invite_id=invite.id,
                handle=created_handle,
                keep_claimed=False,
                error_note="password_policy_rejected",
                status_code=400,
                error_code="password_policy_rejected",
                message="Password did not meet directory requirements. Please choose a stronger password.",
            )
        except (LLDAPTimeoutError, LLDAPAmbiguousError):
            logger.error("Timeout/ambiguous error during post-create setup for invite %s", invite.id)
            return self._rollback_after_create(
                invite_id=invite.id,
                handle=created_handle,
                keep_claimed=True,
                error_note="post_create_timeout",
                status_code=503,
                error_code="provisioning_uncertain",
                message="Account setup timed out. Please contact an administrator.",
            )
        except (LLDAPPasswordError, LLDAPError):
            logger.error("Error during group/password setup for invite %s", invite.id)
            return self._rollback_after_create(
                invite_id=invite.id,
                handle=created_handle,
                keep_claimed=False,
                error_note="post_create_failed",
                status_code=502,
                error_code="password_set_failed",
                message="Failed to finish account setup. Please try again or contact an administrator.",
            )
        except Exception:
            logger.error("Unexpected error during post-create setup for invite %s", invite.id)
            return self._rollback_after_create(
                invite_id=invite.id,
                handle=created_handle,
                keep_claimed=True,
                error_note="post_create_unexpected",
                status_code=503,
                error_code="provisioning_uncertain",
                message="Unexpected error during account setup. Please contact an administrator.",
            )

        # Step 5: Mark token used and retire handle
        self._lldap.finalize_handle(created_handle)
        self._db.mark_used(invite.id, clean_username)
        logger.info("Provisioned onboarding account for invite %s (username=%s)", invite.id, clean_username)
        return RedeemResponse(
            ok=True,
            status_code=200,
            email=target_email,
            forward_email=clean_forward,
        )

    def _rollback_after_create(
        self,
        *,
        invite_id: str,
        handle: CreatedUserHandle,
        keep_claimed: bool,
        error_note: str,
        status_code: int,
        error_code: str,
        message: str,
    ) -> RedeemResponse:
        try:
            self._lldap.rollback_delete_user(handle)
        except Exception:
            logger.error("Rollback deleteUser failed for invite %s; keeping claimed", invite_id)
            self._db.record_claim_failure(invite_id, f"{error_note}:rollback_failed")
            return RedeemResponse(
                ok=False,
                status_code=503,
                error_code="cleanup_failed",
                message="Account setup failed and requires administrator review.",
            )

        if keep_claimed:
            self._db.record_claim_failure(invite_id, f"{error_note}:rolled_back")
        else:
            self._db.release_claim(invite_id, error_note=error_note)

        return RedeemResponse(
            ok=False,
            status_code=status_code,
            error_code=error_code,
            message=message,
        )
