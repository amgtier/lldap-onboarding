#!/usr/bin/env python3
"""Idempotent LLDAP bootstrap script for the local test environment (M0-T2).

Creates:
- Custom user attribute `mailForward` (single-valued STRING)
- `bind_user` in `lldap_strict_readonly` (for docker-mailserver LDAP lookups)
- `onboarding_bot` in `lldap_admin` (for the onboarding provisioner)
- `m0forward` test forwarding user (`m0forward@vatroc.net` -> `m0-external@example.test`)
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any


def login(base_url: str, username: str, password: str) -> str:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/auth/simple/login",
        data=json.dumps({"username": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    return data["token"]


def graphql(base_url: str, token: str, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
    req = urllib.request.Request(
        f"{base_url.rstrip('/')}/api/graphql",
        data=json.dumps({"query": query, "variables": variables or {}}).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        payload = json.loads(resp.read().decode("utf-8"))
    if payload.get("errors"):
        raise RuntimeError(f"GraphQL error: {payload['errors']}")
    return payload["data"]


def ensure_mail_forward_attribute(base_url: str, token: str) -> str:
    schema_data = graphql(
        base_url,
        token,
        """
        query {
          schema {
            userSchema {
              attributes {
                name
                attributeType
                isList
              }
            }
          }
        }
        """,
    )
    existing = schema_data["schema"]["userSchema"]["attributes"]
    for attr in existing:
        if attr["name"].lower() == "mailforward":
            if attr["isList"]:
                raise RuntimeError("mailForward attribute exists as a list, expected single string")
            return attr["name"]

    graphql(
        base_url,
        token,
        """
        mutation AddMailForward($name: String!) {
          addUserAttribute(
            name: $name,
            attributeType: STRING,
            isList: false,
            isVisible: true,
            isEditable: false
          ) {
            ok
          }
        }
        """,
        {"name": "mailForward"},
    )
    # Re-read exact canonical attribute name stored by LLDAP
    schema_data = graphql(
        base_url,
        token,
        """
        query {
          schema {
            userSchema {
              attributes {
                name
              }
            }
          }
        }
        """,
    )
    for attr in schema_data["schema"]["userSchema"]["attributes"]:
        if attr["name"].lower() == "mailforward":
            return attr["name"]
    raise RuntimeError("Failed to confirm mailForward attribute creation")


def get_groups(base_url: str, token: str) -> dict[str, int]:
    data = graphql(base_url, token, "query { groups { id displayName } }")
    return {g["displayName"]: int(g["id"]) for g in data["groups"]}


def user_exists(base_url: str, token: str, user_id: str) -> bool:
    data = graphql(base_url, token, "query { users { id } }")
    return any(u["id"] == user_id for u in data["users"])


def ensure_user(
    base_url: str,
    token: str,
    user_id: str,
    email: str,
    display_name: str,
    attributes: list[dict[str, Any]] | None = None,
    group_ids: list[int] | None = None,
) -> None:
    if not user_exists(base_url, token, user_id):
        user_input: dict[str, Any] = {
            "id": user_id,
            "email": email,
            "displayName": display_name,
        }
        if attributes:
            user_input["attributes"] = attributes
        graphql(
            base_url,
            token,
            """
            mutation CreateUser($user: CreateUserInput!) {
              createUser(user: $user) {
                id
              }
            }
            """,
            {"user": user_input},
        )
    for gid in group_ids or []:
        try:
            graphql(
                base_url,
                token,
                """
                mutation AddToGroup($userId: String!, $groupId: Int!) {
                  addUserToGroup(userId: $userId, groupId: $groupId) {
                    ok
                  }
                }
                """,
                {"userId": user_id, "groupId": gid},
            )
        except RuntimeError as exc:
            # Ignore if user is already in the group
            if "already" not in str(exc).lower() and "unique" not in str(exc).lower():
                raise


def set_password_in_lldap_container(
    project: str,
    compose_file: str,
    token: str,
    username: str,
    password: str,
) -> None:
    cmd = [
        "docker",
        "compose",
        "-p",
        project,
        "-f",
        compose_file,
        "exec",
        "-T",
        "-e",
        f"LLDAP_USER_PASSWORD={password}",
        "lldap",
        "/app/lldap_set_password",
        "--base-url",
        "http://127.0.0.1:17170",
        "--token",
        token,
        "--username",
        username,
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"Failed to set password for {username}: {res.stderr.strip()}")


def main() -> int:
    parser = argparse.ArgumentParser(description="Bootstrap LLDAP test environment")
    parser.add_argument("--lldap-url", required=True)
    parser.add_argument("--admin-user", default="admin")
    parser.add_argument("--admin-pass", required=True)
    parser.add_argument("--bind-user-pass", required=True)
    parser.add_argument("--bot-pass", required=True)
    parser.add_argument("--m0-user-pass", required=True)
    parser.add_argument("--project", default=os.environ.get("TEST_COMPOSE_PROJECT", "onboarding-test"))
    parser.add_argument(
        "--compose-file",
        default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "docker-compose.test.yml"),
    )
    args = parser.parse_args()

    token = login(args.lldap_url, args.admin_user, args.admin_pass)
    attr_name = ensure_mail_forward_attribute(args.lldap_url, token)
    print(f"[bootstrap] Ensured custom attribute: {attr_name} (STRING, single-valued)")

    groups = get_groups(args.lldap_url, token)
    readonly_gid = groups["lldap_strict_readonly"]
    admin_gid = groups["lldap_admin"]

    ensure_user(
        args.lldap_url,
        token,
        user_id="bind_user",
        email="bind_user@vatroc.net",
        display_name="Mailserver Bind User",
        group_ids=[readonly_gid],
    )
    set_password_in_lldap_container(args.project, args.compose_file, token, "bind_user", args.bind_user_pass)
    print("[bootstrap] Ensured bind_user (lldap_strict_readonly)")

    ensure_user(
        args.lldap_url,
        token,
        user_id="onboarding_bot",
        email="onboarding_bot@vatroc.net",
        display_name="Onboarding Provisioner Bot",
        group_ids=[admin_gid],
    )
    set_password_in_lldap_container(args.project, args.compose_file, token, "onboarding_bot", args.bot_pass)
    print("[bootstrap] Ensured onboarding_bot (lldap_admin)")

    ensure_user(
        args.lldap_url,
        token,
        user_id="m0forward",
        email="m0forward@vatroc.net",
        display_name="M0 Manual Forwarding User",
        attributes=[{"name": attr_name, "value": ["m0-external@example.test"]}],
        group_ids=[],
    )
    set_password_in_lldap_container(args.project, args.compose_file, token, "m0forward", args.m0_user_pass)
    print("[bootstrap] Ensured m0forward (m0forward@vatroc.net -> m0-external@example.test)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
