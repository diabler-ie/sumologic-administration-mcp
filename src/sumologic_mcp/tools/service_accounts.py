"""Service account and access key management tools.

Service accounts are non-human identities, distinct from regular users, used
for automation against the Sumo Logic APIs. Unlike personal users, an admin can
mint access keys for them programmatically via
``POST /v1/serviceAccounts/{id}/accessKeys`` — and the secret key value is
returned exactly once in that response.

All three write tools here are gated behind a Teams approval
(``submit_for_approval``): creating a machine identity, minting long-lived
API credentials, and tearing one down are irreversible, so in enforce mode
they always card. Only the server-wide testing mode
(``SUMO_MCP_APPROVAL_MODE=auto``, bound to a non-default registry)
auto-approves them, and even then the identity capture and pre-mutation
re-check still run. Mirrors the ``delete_user`` pattern in ``users.py``.

These tools are single-instance by design. Service account creation, key
minting, and deletion are inherently per-tenant, and fanning a secret-returning
mint or an irreversible delete across instances would scatter live credentials
(or wipe accounts en masse) — so each call targets exactly one registered
instance.
"""

from __future__ import annotations

import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import request, request_json
from ..cache import store_and_profile
from ..util import format_response, safe_id, tool_safe, write_tool
from ..approval import submit_for_approval

logger = logging.getLogger(__name__)


def register_tools(mcp: FastMCP) -> None:

    # --- READ ---

    @mcp.tool()
    @tool_safe
    async def list_service_accounts(instance: str) -> str:
        """[READ] List all service accounts in the organization.

        Service accounts are machine identities, separate from users. Returns a
        cached schema profile; use query_cached to retrieve specific fields
        (e.g. id, name, email, isActive, roleIds). The service account ``id`` is
        what create_service_account_access_key needs.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        logger.info("list_service_accounts: instance=%s", instance)
        data = await request_json(instance, "GET", "/v1/serviceAccounts")
        items = data.get("data", data if isinstance(data, list) else [])
        return store_and_profile(
            items, f"service_accounts:{instance}",
            extra={"summary": {"total": len(items)}},
        )

    # --- WRITE (Teams approval; irreversible tier) ---

    @mcp.tool()
    @tool_safe
    @write_tool
    async def create_service_account(
        instance: str = "",
        name: str = "",
        email: str = "",
        role_ids: str = "",
    ) -> str:
        """[WRITE] Create a service account. Requires human approval via Teams.

        Service accounts are machine identities used for automation. Creating
        one is irreversible-tier: it always routes through Teams approval in
        enforce mode. Returns immediately with
        a correlation_id; on approval the account is created and its ``id`` is in
        the action result. Mint a key for it with
        create_service_account_access_key. Use check_approval_status with the
        correlation_id, or the watch_command, to follow progress.

        Args:
            instance: Name of the registered Sumo Logic instance. Required.
            name: Display name for the service account. Required.
            email: Unique email address for the service account. Required.
            role_ids: Comma-separated role IDs to assign. Required — the roles
                      govern what data and capabilities the account has. Use
                      list_roles to find a least-privilege search role (one with
                      no restrictive search filter if it must read all data).
        """
        logger.info("create_service_account: instance=%s, name=%s, email=%s", instance, name, email)

        if not instance:
            return format_response(status="error", message="'instance' is required.")
        if not name:
            return format_response(status="error", message="'name' is required.")
        if not email or "@" not in email:
            return format_response(status="error", message="'email' is required and must be a valid email address.")
        if not role_ids:
            return format_response(status="error", message="'role_ids' is required — provide at least one role ID.")

        roles = [r.strip() for r in role_ids.split(",") if r.strip()]
        body: dict[str, Any] = {"name": name, "email": email, "roleIds": roles}

        async def _execute() -> dict[str, Any]:
            try:
                result = await request_json(instance, "POST", "/v1/serviceAccounts", json=body)
            except Exception as e:
                return {"status": "error", "message": f"Service account creation failed: {e}"}
            return {
                "status": "success",
                "message": f"Service account '{name}' ({email}) created on '{instance}'.",
                "service_account": {
                    "id": result.get("id"),
                    "name": result.get("name", name),
                    "email": result.get("email", email),
                    "isActive": result.get("isActive"),
                    "roleIds": result.get("roleIds", roles),
                },
                "next_step": (
                    f"Mint a key with create_service_account_access_key using "
                    f"service_account_id='{result.get('id')}'."
                ),
            }

        return await submit_for_approval(
            tool_name="create_service_account",
            description=(
                f"Create service account '{name}' ({email}) on instance "
                f"'{instance}' with {len(roles)} role(s): {', '.join(roles)}."
            ),
            parameters={
                "instance": instance,
                "name": name,
                "email": email,
                "role_ids": roles,
            },
            execute=_execute,
            risk_level="high",
            response_extras={"instance": instance, "name": name, "email": email},
            response_message=(
                f"Approval request sent to Teams for creating service account "
                f"'{name}' ({email}) on '{instance}'. Run the watch_command with "
                f"run_in_background to be notified when it completes."
            ),
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def create_service_account_access_key(
        instance: str = "",
        service_account_id: str = "",
        label: str = "",
        scopes: str = "",
    ) -> str:
        """[WRITE] Mint an access key for a service account. Requires human approval via Teams.

        Creates a new accessId/accessKey pair for an existing service account.
        Minting API credentials is irreversible-tier: it always routes through
        Teams approval in enforce mode.

        SECRET HANDLING: Sumo returns the secret key value exactly once, at
        creation. On approval it appears in this tool's action result (and the
        approval signal file — a 0600 file in the server's private 0700 signal
        directory under the OS temp dir). Retrieve it via
        check_approval_status or the watch_command output, store it somewhere
        secure immediately, and do not rely on fetching it again — listing keys
        later returns an empty secret.

        Args:
            instance: Name of the registered Sumo Logic instance. Required.
            service_account_id: The service account's id, from
                                list_service_accounts or create_service_account.
                                Required.
            label: A name for the key (e.g. "nightly export harness"). Required.
            scopes: Comma-separated least-privilege scopes for the key
                    (e.g. "runLogSearch"). Optional — if omitted, the key
                    inherits the account's full role capabilities. Scoping to
                    only what is needed is strongly recommended.
        """
        logger.info(
            "create_service_account_access_key: instance=%s, sa=%s, label=%s",
            instance, service_account_id, label,
        )

        if not instance:
            return format_response(status="error", message="'instance' is required.")
        if not service_account_id:
            return format_response(status="error", message="'service_account_id' is required.")
        try:
            safe_id(service_account_id, "service_account_id")
        except ValueError as e:
            return format_response(status="error", message=str(e))
        if not label:
            return format_response(status="error", message="'label' is required.")

        scope_list = [s.strip() for s in scopes.split(",") if s.strip()]
        body: dict[str, Any] = {"label": label}
        if scope_list:
            body["scopes"] = scope_list

        async def _execute() -> dict[str, Any]:
            try:
                result = await request_json(
                    instance, "POST",
                    f"/v1/serviceAccounts/{service_account_id}/accessKeys",
                    json=body,
                )
            except Exception as e:
                return {"status": "error", "message": f"Access key creation failed: {e}"}
            return {
                "status": "success",
                "message": (
                    f"Access key '{label}' minted for service account "
                    f"{service_account_id} on '{instance}'. SAVE THE SECRET NOW — "
                    f"it is not retrievable again."
                ),
                "access_key": {
                    # Spec (AccessKeyPublic + key): the access ID is `id`;
                    # `accessId` kept as a fallback in case a deployment
                    # echoes the request-style name.
                    "id": result.get("id"),
                    "accessId": result.get("id") or result.get("accessId"),
                    "key": result.get("key"),
                    "label": result.get("label", label),
                    "scopes": result.get("scopes", scope_list),
                },
            }

        return await submit_for_approval(
            tool_name="create_service_account_access_key",
            description=(
                f"Mint an access key labelled '{label}' for service account "
                f"{service_account_id} on instance '{instance}'"
                + (
                    f", scoped to: {', '.join(scope_list)}."
                    if scope_list else
                    " with the account's full role scopes."
                )
            ),
            parameters={
                "instance": instance,
                "service_account_id": service_account_id,
                "label": label,
                "scopes": scope_list or "(account role scopes)",
            },
            execute=_execute,
            risk_level="high",
            response_extras={
                "instance": instance,
                "service_account_id": service_account_id,
                "label": label,
            },
            response_message=(
                f"Approval request sent to Teams for minting an access key "
                f"'{label}' for service account {service_account_id} on "
                f"'{instance}'. The secret key "
                f"will be in the action result once approved — save it "
                f"immediately. Run the watch_command with run_in_background to be "
                f"notified."
            ),
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_service_account(
        instance: str = "",
        service_account_id: str = "",
        transfer_to: str = "",
        delete_content: bool = False,
    ) -> str:
        """[WRITE] Delete a service account. Requires human approval via Teams.

        Identity-verifies the account before sending the approval card — the
        approval description includes the account's name and email so the
        approver can confirm they're deleting the right machine identity.
        Service account deletion is irreversible (the account, all of its
        access keys, and — with delete_content=true — any owned content are
        gone), so it always routes through Teams approval in enforce mode.

        Args:
            instance: Name of the registered Sumo Logic instance. Required.
            service_account_id: The service account's id, from
                                list_service_accounts. Required.
            transfer_to: User or service account id to receive ownership of
                         any content owned by the deleted service account.
                         If empty and delete_content is false, content
                         transfers to the executing user (per Sumo's default).
                         Optional.
            delete_content: If true, permanently delete the service account's
                            content instead of transferring it. WARNING:
                            irreversible.
        """
        logger.info(
            "delete_service_account: instance=%s, sa=%s, delete_content=%s",
            instance, service_account_id, delete_content,
        )

        if not instance:
            return format_response(status="error", message="'instance' is required.")
        if not service_account_id:
            return format_response(status="error", message="'service_account_id' is required.")
        try:
            safe_id(service_account_id, "service_account_id")
            if transfer_to:
                safe_id(transfer_to, "transfer_to")
        except ValueError as e:
            return format_response(status="error", message=str(e))

        try:
            sa = await request_json(
                instance, "GET", f"/v1/serviceAccounts/{service_account_id}",
            )
        except Exception as e:
            return format_response(
                status="error",
                message=(
                    f"Service account {service_account_id} not found on "
                    f"'{instance}': {e}"
                ),
            )

        sa_name = sa.get("name", "(unknown)")
        sa_email = sa.get("email", "(unknown)")

        async def _execute() -> dict[str, Any]:
            # Re-verify identity immediately before deleting (TOCTOU rule):
            # the card named this account; approval is human-paced.
            try:
                check = await request(
                    instance, "GET", f"/v1/serviceAccounts/{service_account_id}",
                )
            except Exception as e:
                return {"status": "error", "message": f"NOT executed: pre-delete identity re-check failed: {e}"}
            if check.status_code == 404:
                return {
                    "status": "success",
                    "message": (
                        f"Service account {service_account_id} no longer exists on "
                        f"'{instance}' — removed between approval and execution; "
                        f"nothing deleted."
                    ),
                }
            if check.status_code >= 400:
                return {
                    "status": "error",
                    "message": (
                        f"NOT executed: pre-delete identity re-check returned "
                        f"HTTP {check.status_code}: {check.text[:300]}"
                    ),
                }
            current = check.json()
            now_name = current.get("name", "(unknown)")
            now_email = current.get("email", "(unknown)")
            if (now_name, now_email) != (sa_name, sa_email):
                return {
                    "status": "error",
                    "message": (
                        f"NOT executed on '{instance}': service account "
                        f"{service_account_id} is now {now_name!r} ({now_email}) but "
                        f"the approval card said {sa_name!r} ({sa_email}) — re-run "
                        f"delete_service_account for a fresh card."
                    ),
                }
            path = f"/v1/serviceAccounts/{service_account_id}"
            params: list[str] = []
            if transfer_to:
                params.append(f"transferTo={transfer_to}")
            if delete_content:
                params.append("deleteContent=true")
            if params:
                path += "?" + "&".join(params)
            try:
                resp = await request(instance, "DELETE", path)
                if resp.status_code >= 400:
                    return {
                        "status": "error",
                        "message": (
                            f"Service account deletion failed: "
                            f"HTTP {resp.status_code}: {resp.text[:500]}"
                        ),
                    }
            except Exception as e:
                return {"status": "error", "message": f"Service account deletion failed: {e}"}
            return {
                "status": "success",
                "message": (
                    f"Service account '{sa_name}' ({sa_email}, id={service_account_id}) "
                    f"deleted from '{instance}'."
                ),
            }

        desc = (
            f"Delete service account '{sa_name}' ({sa_email}, "
            f"id={service_account_id}) from instance '{instance}'."
        )
        if delete_content:
            desc += " All service account content will be PERMANENTLY DELETED."
        elif transfer_to:
            desc += f" Content will be transferred to '{transfer_to}'."
        else:
            desc += " Content will be transferred to the executing user."

        return await submit_for_approval(
            tool_name="delete_service_account",
            description=desc,
            parameters={
                "instance": instance,
                "service_account_id": service_account_id,
                "name": sa_name,
                "email": sa_email,
                "transfer_to": transfer_to or "(executing user)",
                "delete_content": delete_content,
            },
            execute=_execute,
            risk_level="high",
            response_extras={
                "instance": instance,
                "service_account_id": service_account_id,
                "name": sa_name,
                "email": sa_email,
                "transfer_to": transfer_to or "(executing user)",
                "delete_content": delete_content,
            },
            response_message=(
                f"Approval request sent to Teams for deleting service account "
                f"'{sa_name}' ({sa_email}) on '{instance}'. Run the watch_command with "
                f"run_in_background to be notified when it completes."
            ),
        )
