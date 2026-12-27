"""Restricted LLDAP client for onboarding provisioner.

Spec Section 4:
Only implements:
1. create_user (GraphQL with variables)
2. add_user_to_groups (non-lldap_* server-configured groups only)
3. set_password (LDAP Password Modify 1.3.6.1.4.1.4203.1.11.1 via ldap3, only for newly created users)
4. rollback_delete_user (only for a user minted by create_user in the same request)

Arbitrary GraphQL forwarding is intentionally NOT implemented.
"""

from __future__ import annotations

import logging
import socket
import ssl
import threading
from dataclasses import dataclass
from typing import Any, Sequence

import httpx
import ldap3
from ldap3.core.exceptions import (
    LDAPException,
    LDAPSocketOpenError,
    LDAPSocketReceiveError,
)
from ldap3.utils.dn import escape_rdn

from onboarding.config import ProvisionerConfig

logger = logging.getLogger("onboarding.lldap")


class LLDAPError(Exception):
    """Base error for LLDAP operations."""


class UserAlreadyExistsError(LLDAPError):
    """Raised when createUser fails because the user or email already exists."""


class ForbiddenGroupError(LLDAPError):
    """Raised when attempting to assign a forbidden lldap_* group."""


class PasswordPolicyError(LLDAPError):
    """Raised when LLDAP rejects the password due to password policy rules."""


class LLDAPPasswordError(LLDAPError):
    """Raised on non-policy LDAP password modification errors (e.g. permission/network)."""


class LLDAPTimeoutError(LLDAPError):
    """Raised on timeout where server-side outcome may be ambiguous."""


class LLDAPAmbiguousError(LLDAPError):
    """Raised when an operation fails ambiguously (timeout/connection drop/5xx)."""


@dataclass(frozen=True)
class CreatedUserHandle:
    """Proof that `user_id` was created by THIS client in the current request."""

    user_id: str
    _mint_token: object


_CREATE_USER_MUTATION = """
mutation CreateUser($user: CreateUserInput!) {
  createUser(user: $user) {
    id
  }
}
"""

_LIST_GROUPS_QUERY = """
query ListGroups {
  groups {
    id
    displayName
  }
}
"""

_ADD_USER_TO_GROUP_MUTATION = """
mutation AddUserToGroup($userId: String!, $groupId: Int!) {
  addUserToGroup(userId: $userId, groupId: $groupId) {
    ok
  }
}
"""

_DELETE_USER_MUTATION = """
mutation DeleteUser($userId: String!) {
  deleteUser(userId: $userId) {
    ok
  }
}
"""

_CHECK_ADMIN_USER_QUERY = """
query CheckAdminUser($userId: String!) {
  user(userId: $userId) {
    id
    groups {
      displayName
    }
  }
}
"""


class LLDAPClient:
    """Strictly scoped LLDAP client for onboarding only."""

    def __init__(
        self,
        *,
        http_url: str,
        ldap_url: str,
        base_dn: str,
        users_dn: str,
        bot_username: str,
        bot_password: str,
        mail_forward_attr: str = "mailForward",
        use_tls: bool = False,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._http_url = http_url.rstrip("/")
        self._ldap_url = ldap_url
        self._base_dn = base_dn
        self._users_dn = users_dn
        self._bot_username = bot_username
        self._bot_password = bot_password
        # LLDAP stores custom attribute names lowercase in GraphQL schema
        self._mail_forward_attr = mail_forward_attr.lower()
        self._use_tls = use_tls
        self._timeout = float(timeout_seconds)

        # Mint registry ensures rollback_delete_user / set_password can ONLY operate
        # on users created by this client in the current request.
        self._mint_lock = threading.Lock()
        self._active_handles: dict[object, str] = {}

    @classmethod
    def from_config(cls, cfg: ProvisionerConfig) -> LLDAPClient:
        return cls(
            http_url=cfg.lldap_http_url,
            ldap_url=cfg.lldap_ldap_url,
            base_dn=cfg.lldap_base_dn,
            users_dn=cfg.lldap_users_dn,
            bot_username=cfg.lldap_bot_username,
            bot_password=cfg.lldap_bot_password,
            mail_forward_attr=cfg.lldap_mail_forward_attr,
            use_tls=cfg.lldap_ldap_use_tls,
            timeout_seconds=cfg.lldap_timeout_seconds,
        )

    def _authenticate_http(self, client: httpx.Client) -> str:
        try:
            resp = client.post(
                f"{self._http_url}/auth/simple/login",
                json={"username": self._bot_username, "password": self._bot_password},
            )
        except httpx.TimeoutException as exc:
            raise LLDAPTimeoutError("Timed out authenticating to LLDAP HTTP API") from exc
        except httpx.HTTPError as exc:
            raise LLDAPAmbiguousError("HTTP transport error authenticating to LLDAP") from exc

        if resp.status_code != 200:
            raise LLDAPError(f"LLDAP HTTP login failed with status {resp.status_code}")
        try:
            data = resp.json()
        except ValueError as exc:
            raise LLDAPAmbiguousError("LLDAP HTTP login returned invalid JSON") from exc
        token = data.get("token")
        if not token:
            raise LLDAPError("LLDAP HTTP login returned no token")
        return str(token)

    def _post_fixed_graphql(self, query: str, variables: dict[str, Any]) -> dict[str, Any]:
        with httpx.Client(timeout=self._timeout) as client:
            jwt = self._authenticate_http(client)
            try:
                resp = client.post(
                    f"{self._http_url}/api/graphql",
                    headers={"Authorization": f"Bearer {jwt}"},
                    json={"query": query, "variables": variables},
                )
            except httpx.TimeoutException as exc:
                raise LLDAPTimeoutError("Timed out calling LLDAP GraphQL API") from exc
            except httpx.HTTPError as exc:
                raise LLDAPAmbiguousError("HTTP transport error calling LLDAP GraphQL API") from exc

        if resp.status_code >= 500:
            raise LLDAPAmbiguousError(f"LLDAP GraphQL returned HTTP {resp.status_code}")
        if resp.status_code != 200:
            raise LLDAPError(f"LLDAP GraphQL returned HTTP {resp.status_code}")

        try:
            payload = resp.json()
        except ValueError as exc:
            raise LLDAPAmbiguousError("LLDAP GraphQL returned invalid JSON") from exc
        errors = payload.get("errors")
        if errors:
            messages = "; ".join(str(err.get("message", "unknown error")) for err in errors)
            lower_msg = messages.lower()
            if (
                "already exists" in lower_msg
                or "unique constraint" in lower_msg
                or "duplicate" in lower_msg
                or "entity already exists" in lower_msg
            ):
                raise UserAlreadyExistsError("Account or email already exists in directory")
            raise LLDAPError(f"LLDAP GraphQL error: {messages}")

        return payload.get("data") or {}

    def _verify_handle(self, handle: CreatedUserHandle) -> None:
        if not isinstance(handle, CreatedUserHandle):
            raise PermissionError("Invalid created-user handle")
        with self._mint_lock:
            expected_user = self._active_handles.get(handle._mint_token)
        if expected_user is None or expected_user != handle.user_id:
            raise PermissionError(
                "Operation denied: user handle was not created in this request"
            )

    def finalize_handle(self, handle: CreatedUserHandle) -> None:
        """Retire a created-user handle once the request finishes."""
        with self._mint_lock:
            self._active_handles.pop(handle._mint_token, None)

    def create_user(
        self,
        username: str,
        email: str,
        forward_email: str,
    ) -> CreatedUserHandle:
        variables = {
            "user": {
                "id": username,
                "email": email,
                "displayName": username,
                "attributes": [
                    {
                        "name": self._mail_forward_attr,
                        "value": [forward_email],
                    }
                ],
            }
        }
        data = self._post_fixed_graphql(_CREATE_USER_MUTATION, variables)
        created = data.get("createUser") or {}
        created_id = created.get("id")
        if created_id != username:
            raise LLDAPAmbiguousError("LLDAP createUser returned unexpected response")

        mint_token = object()
        with self._mint_lock:
            self._active_handles[mint_token] = username
        return CreatedUserHandle(user_id=username, _mint_token=mint_token)

    def add_user_to_groups(
        self,
        handle: CreatedUserHandle,
        group_names: Sequence[str],
    ) -> None:
        for name in group_names:
            if name.lower().startswith("lldap_"):
                raise ForbiddenGroupError(f"Refusing to assign forbidden group: {name!r}")

        self._verify_handle(handle)
        if not group_names:
            return

        groups_data = self._post_fixed_graphql(_LIST_GROUPS_QUERY, {})
        group_map = {
            str(g["displayName"]): int(g["id"])
            for g in (groups_data.get("groups") or [])
        }
        for name in group_names:
            gid = group_map.get(name)
            if gid is None:
                raise LLDAPError(f"Configured group not found in LLDAP: {name!r}")
            self._post_fixed_graphql(
                _ADD_USER_TO_GROUP_MUTATION,
                {"userId": handle.user_id, "groupId": gid},
            )

    def set_password(self, handle: CreatedUserHandle, password: str) -> None:
        """Set password using LDAP Password Modify Extended Operation (1.3.6.1.4.1.4203.1.11.1)."""
        self._verify_handle(handle)

        bot_dn = f"uid={escape_rdn(self._bot_username)},{self._users_dn}"
        user_dn = f"uid={escape_rdn(handle.user_id)},{self._users_dn}"

        tls_obj = None
        use_ssl = self._ldap_url.lower().startswith("ldaps://") or self._use_tls
        if use_ssl:
            tls_obj = ldap3.Tls(validate=ssl.CERT_REQUIRED)

        ldap_timeout = max(1, int(self._timeout))
        server = ldap3.Server(
            self._ldap_url,
            use_ssl=use_ssl,
            tls=tls_obj,
            connect_timeout=ldap_timeout,
            get_info=ldap3.NONE,
        )
        conn: ldap3.Connection | None = None
        try:
            conn = ldap3.Connection(
                server,
                user=bot_dn,
                password=self._bot_password,
                auto_bind=False,
                receive_timeout=ldap_timeout,
                raise_exceptions=False,
            )
            if not conn.bind():
                code = (conn.result or {}).get("result")
                desc = (conn.result or {}).get("description", "bind_failed")
                raise LLDAPPasswordError(f"LDAP bind as service account failed ({code}: {desc})")

            ok = conn.extend.standard.modify_password(
                user=user_dn,
                new_password=password,
            )
            if not ok:
                res = conn.result or {}
                code = res.get("result")
                desc = str(res.get("description", ""))
                msg = str(res.get("message", ""))
                combined = f"{desc} {msg}".lower()
                # Distinguish LLDAP password policy rejection from network/permission errors
                if code == 19 or (
                    code == 53
                    and any(
                        kw in combined
                        for kw in ("password", "policy", "short", "length", "weak", "character", "invalid")
                    )
                ):
                    raise PasswordPolicyError("Password did not meet directory password policy")
                raise LLDAPPasswordError(
                    f"LDAP Password Modify failed (code={code}, desc={desc})"
                )
        except (PasswordPolicyError, LLDAPPasswordError, LLDAPTimeoutError):
            raise
        except (socket.timeout, TimeoutError) as exc:
            raise LLDAPTimeoutError("Timed out during LDAP Password Modify") from exc
        except (LDAPSocketReceiveError, LDAPSocketOpenError) as exc:
            if "timed out" in str(exc).lower() or "timeout" in str(exc).lower():
                raise LLDAPTimeoutError("Timed out during LDAP Password Modify") from exc
            raise LLDAPPasswordError("LDAP connection error during Password Modify") from exc
        except LDAPException as exc:
            raise LLDAPPasswordError("LDAP error during Password Modify") from exc
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except Exception:
                    pass

    def rollback_delete_user(self, handle: CreatedUserHandle) -> None:
        """Delete ONLY a user created by this client during the current request."""
        self._verify_handle(handle)
        try:
            self._post_fixed_graphql(_DELETE_USER_MUTATION, {"userId": handle.user_id})
        finally:
            # Always retire the handle after attempting rollback deletion
            self.finalize_handle(handle)

    def verify_admin_credentials(self, username: str, password: str) -> bool:
        """Verify that (username, password) authenticates to LLDAP and belongs to lldap_admin.

        Never logs or retains the caller's password or JWT.
        """
        clean_user = (username or "").strip()
        if not clean_user or not password:
            return False
        if any(ch.isspace() or ord(ch) < 32 for ch in clean_user):
            return False

        with httpx.Client(timeout=self._timeout) as client:
            try:
                login_resp = client.post(
                    f"{self._http_url}/auth/simple/login",
                    json={"username": clean_user, "password": password},
                )
            except httpx.TimeoutException as exc:
                raise LLDAPTimeoutError("Timed out verifying admin credentials against LLDAP") from exc
            except httpx.HTTPError as exc:
                raise LLDAPAmbiguousError("HTTP transport error verifying admin credentials") from exc

            if login_resp.status_code != 200:
                return False
            try:
                jwt = str(login_resp.json().get("token") or "")
            except ValueError as exc:
                raise LLDAPAmbiguousError("LLDAP login returned invalid JSON") from exc
            if not jwt:
                return False

            try:
                gql_resp = client.post(
                    f"{self._http_url}/api/graphql",
                    headers={"Authorization": f"Bearer {jwt}"},
                    json={"query": _CHECK_ADMIN_USER_QUERY, "variables": {"userId": clean_user}},
                )
            except httpx.TimeoutException as exc:
                raise LLDAPTimeoutError("Timed out checking admin group membership in LLDAP") from exc
            except httpx.HTTPError as exc:
                raise LLDAPAmbiguousError("HTTP transport error checking admin group membership") from exc

            if gql_resp.status_code != 200:
                return False
            try:
                payload = gql_resp.json()
            except ValueError as exc:
                raise LLDAPAmbiguousError("LLDAP GraphQL returned invalid JSON") from exc

            if payload.get("errors"):
                return False
            user_data = (payload.get("data") or {}).get("user") or {}
            groups = user_data.get("groups") or []
            return any(
                str(g.get("displayName", "")).lower() == "lldap_admin"
                for g in groups
            )
