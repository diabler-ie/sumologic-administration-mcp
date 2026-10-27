"""User and role management tools."""

from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote_plus

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_token
from ..cache import store_and_profile
from ..util import error_warrants_verification, fanout_requires, format_response, parse_bool_arg, parse_id_list, safe_id, tool_safe, write_tool
from ..multi import multi_instance, _resolve_instances, capture_identities
from ..approval import confirm_with_user, submit_for_approval

logger = logging.getLogger(__name__)


async def _resolve_user_targets(
    instance: str,
    instances: str,
    user_id: str,
    email: str,
) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Resolve user targets across one or more instances.

    Returns:
        found: {instance_name: user_data_dict}
        errors: {instance_name: error_message}
    """
    # Determine target instances
    if instances:
        target_names = _resolve_instances(instances)
    elif instance:
        target_names = [instance]
    else:
        raise ValueError("Provide either 'instance' or 'instances'.")
    if len(target_names) > 1 and user_id:
        raise ValueError("user_id is instance-specific; omit it and use email for a fleet operation.")

    # Single instance with user_id: direct lookup
    if len(target_names) == 1 and user_id:
        safe_id(user_id, "user_id")
        inst = target_names[0]
        try:
            data = await request_json(inst, "GET", f"/v1/users/{user_id}")
            actual_email = data.get("email", "")
            if not actual_email:
                raise ValueError("User identity lookup returned no email; refusing the operation.")
            if email and actual_email.strip().casefold() != email.strip().casefold():
                raise ValueError(
                    f"user_id '{user_id}' resolves to '{actual_email}', not '{email}'. "
                    "Conflicting user selectors; nothing was executed."
                )
            return {inst: data}, {}
        except Exception as e:
            return {}, {inst: str(e)}

    # Multi-instance or email-based: lookup by email
    if not email:
        raise ValueError(
            "Provide 'email' to identify the user across instances. "
            "'user_id' only works for single-instance calls."
        )

    found: dict[str, dict[str, Any]] = {}
    errors: dict[str, str] = {}

    async def _lookup(inst_name: str) -> tuple[str, dict[str, Any] | None, str | None]:
        try:
            data = await request_json(inst_name, "GET", f"/v1/users?email={quote_plus(email)}&limit=1")
            users = data.get("data", [])
            if users:
                if str(users[0].get("email", "")).strip().casefold() != email.strip().casefold():
                    return inst_name, None, "User lookup returned a different email; refusing the operation."
                return (inst_name, users[0], None)
            return (inst_name, None, "User not found")
        except Exception as e:
            return (inst_name, None, str(e))

    results = await asyncio.gather(*[_lookup(n) for n in target_names])
    for inst_name, user_data, error in results:
        if error:
            errors[inst_name] = error
        elif user_data is not None:
            found[inst_name] = user_data

    return found, errors


async def _revalidate_user(inst: str, expected: dict[str, Any], *, deleting: bool = False) -> dict[str, Any] | None:
    """The mutation must address the same user shown on the approval card."""
    resp = await request(inst, "GET", f"/v1/users/{safe_id(expected['id'], 'user_id')}")
    if deleting and resp.status_code == 404:
        return None
    ensure_success(resp)
    current = resp.json()
    if not current.get("email") or current["email"].strip().casefold() != str(expected.get("email", "")).strip().casefold():
        raise RuntimeError(f"NOT executed on '{inst}': user identity changed after approval; request a fresh card.")
    return current


@dataclass(frozen=True)
class _RoleAssignment:
    role_id: str
    definition_json: str

    def preview(self) -> dict[str, Any]:
        return {"id": self.role_id, **json.loads(self.definition_json)}


def _parse_role_ids(value: str) -> list[str]:
    ids = list(dict.fromkeys(parse_id_list(value, param="role_ids", example="R1,R2")))
    if not ids:
        raise ValueError("'role_ids' must contain at least one role ID; an empty list cannot assign roles.")
    return [safe_id(role_id, "role_id") for role_id in ids]


async def _role_definition(instance: str, role_id: str) -> str:
    """Canonical permissions, excluding metadata and mutable user membership.

    v1's filterPredicate omits v2's per-product and view access restrictions.
    Require a complete v2 definition rather than inferring missing permissions.
    """
    role = await request_json(instance, "GET", f"/v2/roles/{role_id}")
    problem = f"Cannot verify role '{role_id}' on '{instance}': incomplete or invalid v2 role definition"
    if not isinstance(role, dict) or role.get("id") != role_id:
        raise ValueError(f"{problem} (id).")
    name = role.get("name")
    capabilities = role.get("capabilities")
    if not isinstance(name, str) or not name.strip():
        raise ValueError(f"{problem} (name).")
    if not isinstance(capabilities, list) or any(not isinstance(c, str) or not c for c in capabilities):
        raise ValueError(f"{problem} (capabilities).")
    definition: dict[str, Any] = {"name": name, "capabilities": sorted(set(capabilities))}
    for field in ("logAnalyticsFilter", "auditDataFilter", "securityDataFilter"):
        if not isinstance(role.get(field), str):
            raise ValueError(f"{problem} ({field}).")
        definition[field] = role[field]
    selection = role.get("selectionType")
    if selection not in ("All", "Allow", "Deny"):
        raise ValueError(f"{problem} (selectionType).")
    views = role.get("selectedViews")
    if not isinstance(views, list) or any(
        not isinstance(v, dict) or not isinstance(v.get("viewName"), str) or not v["viewName"].strip()
        for v in views
    ):
        raise ValueError(f"{problem} (selectedViews).")
    definition["selectionType"] = selection
    # View order is immaterial. Preserve the whole entry so any view-specific
    # filter returned alongside viewName also participates in the comparison.
    definition["selectedViews"] = [json.loads(v) for v in sorted({json.dumps(v, sort_keys=True) for v in views})]
    return json.dumps(definition, sort_keys=True)


def _role_differences(expected: str, actual: str) -> str:
    before, after = json.loads(expected), json.loads(actual)
    return ", ".join(field for field in before if before[field] != after.get(field))


async def _capture_role_assignments(targets: list[str], role_ids: list[str]) -> tuple[_RoleAssignment, ...]:
    """Refuse the whole submission unless each role means the same thing everywhere."""
    assignments = []
    for role_id in role_ids:
        async def fetch(target: str) -> str:
            return await _role_definition(target, role_id)

        definitions, error = await capture_identities(targets, fetch, what=f"role {role_id}")
        if error:
            raise ValueError(error)
        reference = targets[0]
        expected = definitions[reference]
        differences = [
            f"'{target}' differs from '{reference}' in {_role_differences(expected, actual)}"
            for target, actual in definitions.items() if actual != expected
        ]
        if differences:
            raise ValueError(
                f"Role '{role_id}' is inconsistent across target instances: {'; '.join(differences)}. "
                "Nothing was executed and no approval was sent. Inspect the role definitions before retrying."
            )
        assignments.append(_RoleAssignment(role_id, expected))
    return tuple(assignments)


async def _verify_role_assignments(instance: str, assignments: tuple[_RoleAssignment, ...]) -> None:
    """Recheck the approved permissions before assigning any supplied role IDs."""
    for assignment in assignments:
        try:
            actual = await _role_definition(instance, assignment.role_id)
        except Exception as e:
            raise RuntimeError(
                f"NOT executed on '{instance}': could not revalidate role '{assignment.role_id}': {e}. "
                "Request a fresh approval after checking the role."
            ) from e
        if actual != assignment.definition_json:
            raise RuntimeError(
                f"NOT executed on '{instance}': role '{assignment.role_id}' changed after approval "
                f"({_role_differences(assignment.definition_json, actual)}). Request a fresh approval."
            )


# --- spurious-error verification --------------------------------------------
#
# The user-management API returns errors for writes that actually applied:
# opaque `400 {"code":"um1:unknown_error","message":""}` on
# DELETE /v1/users/{id} (24/36 instances on 2026-07-16 — every one had
# deleted the user), and post-write 500s on PUT /v1/users/{id} (16/36
# instances on 2026-07-15 — every one had applied). Taking those at face
# value produces false failure reports and pointless retries. For error
# shapes that don't prove the write was rejected, re-read the user and
# report ground truth instead. Explicit 4xx validation errors (duplicate
# email, bad role ID, transfer-to problems) are real rejections and are
# reported as failures without a read-back.

# Settle time before the read-back, in case the write lands asynchronously
# behind the error response.
_VERIFY_DELAY_SECONDS = 2.0


def _error_warrants_verification(error: str) -> bool:
    """True when an error string does not prove the write failed.

    Shared classification lives in util.error_warrants_verification; the
    um1:unknown_error marker is user-management-specific (opaque 400s that
    accompany applied deletes).
    """
    return error_warrants_verification(error, extra_markers=("um1:unknown_error",))


async def _verify_user_absent(inst: str, user_id: str) -> bool | None:
    """Read-back after a failed-looking delete.

    Returns True if the user is confirmed gone (404), False if confirmed
    still present (200), None if the check itself failed (inconclusive).
    """
    try:
        resp = await request(inst, "GET", f"/v1/users/{user_id}")
    except Exception as e:
        logger.warning("Post-error verification GET failed on %s: %s", inst, e)
        return None
    if resp.status_code == 404:
        return True
    if resp.status_code == 200:
        return False
    return None


async def _verify_user_present(inst: str, email: str) -> bool | None:
    """Read-back after a failed-looking create.

    Returns True if a user with this email now exists, False if not,
    None if the check itself failed (inconclusive).
    """
    try:
        data = await request_json(
            inst, "GET", f"/v1/users?email={quote_plus(email)}&limit=1",
        )
    except Exception as e:
        logger.warning("Post-error verification GET failed on %s: %s", inst, e)
        return None
    return bool(data.get("data"))


async def _verify_user_state(
    inst: str, user_id: str, expected: dict[str, Any],
) -> bool | None:
    """Read-back after a failed-looking update.

    Returns True if every field in `expected` matches the user's current
    state (roleIds compared order-insensitively), False on any mismatch,
    None if the check itself failed (inconclusive).
    """
    try:
        current = await request_json(inst, "GET", f"/v1/users/{user_id}")
    except Exception as e:
        logger.warning("Post-error verification GET failed on %s: %s", inst, e)
        return None
    for key, want in expected.items():
        have = current.get(key)
        if key == "roleIds":
            if sorted(have or []) != sorted(want or []):
                return False
        elif have != want:
            return False
    return True


async def _reconcile_write_error(
    inst: str,
    op: str,
    error: str,
    verify: Callable[[], Awaitable[bool | None]],
) -> tuple[bool, str | None]:
    """Decide whether an errored write actually applied.

    Returns (applied, error_out). applied=True means the read-back confirmed
    the intended state — treat the write as a success. Otherwise error_out
    carries the original error, annotated when the read-back was inconclusive.
    """
    if not _error_warrants_verification(error):
        return False, error
    await asyncio.sleep(_VERIFY_DELAY_SECONDS)
    verdict = await verify()
    if verdict is True:
        logger.warning(
            "%s on %s returned an error but the write verifiably applied: %s",
            op, inst, error,
        )
        return True, None
    if verdict is None:
        return False, (
            f"{error} (post-error verification was inconclusive — check the "
            f"user's actual state before retrying)"
        )
    return False, error


def register_tools(mcp: FastMCP) -> None:

    # --- READ tools ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_users(
        instance: str,
        email: str = "",
        include_service_accounts: bool = False,
        max_results: int = 1000,
    ) -> str:
        """[READ] List all users in the organization.

        Returns a cached schema profile. Use query_cached to retrieve specific
        fields (e.g. id, firstName, lastName, email, isActive, isLocked, roleIds).

        Args:
            instance: Name of the registered Sumo Logic instance.
            email: Filter to a specific email address. Optional.
            include_service_accounts: Include service accounts. Default false.
            max_results: Max users to return. Default 1000.
        """
        logger.info("list_users: instance=%s", instance)
        path = "/v1/users"
        params: list[str] = []
        if email:
            params.append(f"email={quote_plus(email)}")
        if include_service_accounts:
            params.append("includeServiceAccounts=true")
        if params:
            path += "?" + "&".join(params)

        result = await paginate_token(
            instance, path, items_key="data",
            max_items=max_results, page_size=100,
        )

        active = sum(1 for u in result.items if u.get("isActive", False))
        locked = sum(1 for u in result.items if u.get("isLocked", False))

        logger.info("list_users: %d total (%d active, %d locked)", len(result.items), active, locked)
        return store_and_profile(
            result.items, f"users:{instance}", truncated=result.truncated,
            extra={"summary": {
                "total": len(result.items),
                "active": active,
                "locked": locked,
            }},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_user(instance: str, user_id: str) -> str:
        """[READ] Get detailed info for a specific user.

        Args:
            instance: Name of the registered Sumo Logic instance.
            user_id: The user's unique identifier.
        """
        safe_id(user_id, "user_id")
        data = await request_json(instance, "GET", f"/v1/users/{user_id}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_roles(
        instance: str,
        name: str = "",
        max_results: int = 500,
    ) -> str:
        """[READ] List all roles in the organization.

        Returns a cached schema profile. Use query_cached to retrieve specific
        fields (e.g. id, name, description, capabilities, users).

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Filter to roles matching this name. Optional.
            max_results: Max roles to return. Default 500.
        """
        logger.info("list_roles: instance=%s", instance)
        path = "/v1/roles"
        if name:
            path += f"?name={quote_plus(name)}"

        result = await paginate_token(
            instance, path, items_key="data",
            max_items=max_results, page_size=100,
        )

        logger.info("list_roles: %d total", len(result.items))
        return store_and_profile(
            result.items, f"roles:{instance}", truncated=result.truncated,
            extra={"summary": {"total": len(result.items)}},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_role(instance: str, role_id: str) -> str:
        """[READ] Get detailed info for a specific role.

        Args:
            instance: Name of the registered Sumo Logic instance.
            role_id: The role's unique identifier.
        """
        safe_id(role_id, "role_id")
        data = await request_json(instance, "GET", f"/v1/roles/{role_id}")
        return format_response(data=data)
    # --- WRITE tools (no approval) ---

    @mcp.tool()
    @tool_safe
    @write_tool
    @confirm_with_user
    @fanout_requires("email", forbid=("user_id",))
    async def unlock_user(
        instance: str = "",
        instances: str = "",
        user_id: str = "",
        email: str = "",
    ) -> str:
        """[WRITE] Unlock user accounts locked due to failed login attempts. Requires confirmation before execution.

        This is a recovery action — it does not require approval.
        Supports bulk operations: use 'instances' + 'email' to unlock a user
        across multiple instances in one call.

        Args:
            instance: Name of a single Sumo Logic instance.
            instances: Comma-separated instance names, or "all" for every
                       registered instance. Use with 'email' to unlock a user
                       across multiple instances.
            user_id: The user's unique identifier (single-instance only).
            email: The user's email address. Required for multi-instance calls.
        """
        logger.info("unlock_user: instance=%s, instances=%s, email=%s", instance, instances, email)
        try:
            found, lookup_errors = await _resolve_user_targets(instance, instances, user_id, email)
        except ValueError as e:
            return format_response(status="error", message=str(e))

        if not found:
            return format_response(
                status="error",
                message="User not found on any instance.",
                data={"lookup_errors": lookup_errors},
            )

        results: dict[str, str] = {}
        errors: dict[str, str] = {}

        async def _do_unlock(inst: str) -> tuple[str, str | None, str | None]:
            ud = found[inst]
            uid = ud["id"]
            uemail = ud.get("email", email or uid)
            if not ud.get("isLocked", False):
                return (inst, f"User '{uemail}' is not locked — no action needed.", None)
            try:
                resp = await request(inst, "POST", f"/v1/users/{uid}/unlock")
                ensure_success(resp)
                return (inst, f"User '{uemail}' unlocked.", None)
            except Exception as e:
                return (inst, None, str(e))

        raw = await asyncio.gather(*[_do_unlock(inst) for inst in found])
        for inst, msg, err in raw:
            if err:
                errors[inst] = err
            elif msg:
                results[inst] = msg

        # Merge lookup errors
        errors.update(lookup_errors)

        total = len(found)
        ok = len(results)
        user_label = email or user_id
        return format_response(
            data={"succeeded": results, "failed": errors},
            message=f"Unlock complete for '{user_label}': {ok}/{total} instances processed.",
        )

    # --- WRITE tools (approval-gated, bulk-aware) ---

    @mcp.tool()
    @tool_safe
    @write_tool
    async def create_user(
        instance: str = "",
        instances: str = "",
        email: str = "",
        first_name: str = "",
        last_name: str = "",
        role_ids: str = "",
    ) -> str:
        """[WRITE] Create a new user. Requires human approval via Teams.

        Sends a single approval request to Teams — even when targeting multiple
        instances — and returns immediately with a correlation ID. The creation
        executes automatically across all targeted instances if approved.
        Use check_approval_status with the correlation_id to check progress.

        Spurious-error guard: on error shapes that don't prove rejection
        (5xx, 400 um1:unknown_error, network timeouts) the user's actual
        state is re-checked before reporting failure; instances where the
        write verifiably applied are counted as successes and listed under
        'verified_after_error' in the result.

        Args:
            instance: Name of a single Sumo Logic instance.
            instances: Comma-separated instance names, or "all" for every
                       registered instance. Use with caution — creates the
                       same user on every targeted instance.
            email: The new user's email address. Required.
            first_name: The user's first name. Required.
            last_name: The user's last name. Required.
            role_ids: Comma-separated list of role IDs to assign. Required.
                      Each role must have the same name, capabilities, and data
                      restrictions on every target. Definitions are shown in
                      approval and rechecked before assignment, even with bypass.
        """
        logger.info("create_user: instance=%s, instances=%s, email=%s", instance, instances, email)

        if not email:
            return format_response(status="error", message="'email' is required.")
        if not first_name:
            return format_response(status="error", message="'first_name' is required.")
        if not last_name:
            return format_response(status="error", message="'last_name' is required.")
        if not role_ids:
            return format_response(status="error", message="'role_ids' is required — provide at least one role ID.")

        user_data: dict[str, Any] = {
            "firstName": first_name,
            "lastName": last_name,
            "email": email,
            "roleIds": _parse_role_ids(role_ids),
        }

        try:
            if instances:
                target_names = _resolve_instances(instances)
            elif instance:
                target_names = [instance]
            else:
                return format_response(status="error", message="Provide either 'instance' or 'instances'.")
        except ValueError as e:
            return format_response(status="error", message=str(e))

        count = len(target_names)
        roles = await _capture_role_assignments(target_names, user_data["roleIds"])

        async def _execute() -> dict[str, Any]:
            succeeded: dict[str, str] = {}
            failed: dict[str, str] = {}

            async def _do_create(inst: str) -> tuple[str, str | None, str | None]:
                try:
                    await _verify_role_assignments(inst, roles)
                except Exception as e:
                    # No POST was attempted: a failed role lookup must not enter
                    # ambiguous-write recovery and report an existing user as created.
                    return inst, str(e), None
                try:
                    await request_json(inst, "POST", "/v1/users", json=user_data)
                    return (inst, None, None)
                except Exception as e:
                    error = str(e) or repr(e)
                applied, error_out = await _reconcile_write_error(
                    inst, "create_user", error,
                    lambda: _verify_user_present(inst, email),
                )
                if applied:
                    return (inst, None, error)
                return (inst, error_out, None)

            raw = await asyncio.gather(*[_do_create(inst) for inst in target_names])
            verified_after_error: dict[str, str] = {}
            for inst, err, recovered_from in raw:
                if err:
                    failed[inst] = err
                else:
                    succeeded[inst] = "created"
                    if recovered_from:
                        verified_after_error[inst] = recovered_from

            message = f"User '{email}' created on {len(succeeded)}/{count} instances."
            if verified_after_error:
                message += (
                    f" {len(verified_after_error)} of those returned API errors "
                    f"but the user verifiably exists (see verified_after_error)."
                )
            result: dict[str, Any] = {
                "status": "success" if not failed else "partial",
                "message": message,
                "succeeded": list(succeeded.keys()),
                "failed": failed,
            }
            if verified_after_error:
                result["verified_after_error"] = verified_after_error
            return result

        desc = (
            f"Create user '{email}' on instance '{target_names[0]}'."
            if count == 1 else
            f"Create user '{email}' on {count} instances: {', '.join(target_names)}."
        )

        return await submit_for_approval(
            tool_name="create_user",
            description=desc,
            parameters={
                "email": email,
                "instances": target_names,
                "instance_count": count,
                "user_data": {k: v for k, v in user_data.items() if k != "roleIds"},
                "role_count": len(user_data.get("roleIds", [])),
                "role_definitions": [role.preview() for role in roles],
            },
            execute=_execute,
            risk_level="medium",
            response_extras={
                "email": email,
                "target_instances": target_names,
                "target_instance_count": count,
            },
            response_message=(
                f"Approval request sent to Teams for creating user "
                f"'{email}' on {count} instance(s). "
                f"Run the watch_command with run_in_background to be "
                f"notified when the approval completes."
            ),
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_user(
        instance: str = "",
        instances: str = "",
        user_id: str = "",
        email: str = "",
        first_name: str = "",
        last_name: str = "",
        is_active: str = "",
        role_ids: str = "",
    ) -> str:
        """[WRITE] Update a user's settings. Requires human approval via Teams.

        Sends a single approval request to Teams — even when targeting multiple
        instances — and returns immediately with a correlation ID. The update
        executes automatically across all targeted instances if approved.
        Use check_approval_status with the correlation_id to check progress.

        Spurious-error guard: on error shapes that don't prove rejection
        (5xx, 400 um1:unknown_error, network timeouts) the user's actual
        state is re-checked before reporting failure; instances where the
        write verifiably applied are counted as successes and listed under
        'verified_after_error' in the result.

        Args:
            instance: Name of a single Sumo Logic instance.
            instances: Comma-separated instance names, or "all" for every
                       registered instance. Use with 'email' to update a user
                       across multiple instances in one approval.
            user_id: The user's unique identifier (single-instance only).
            email: The user's email address. Required for multi-instance calls.
            first_name: New first name. Leave empty to keep current.
            last_name: New last name. Leave empty to keep current.
            is_active: Set to "true" or "false" to activate/deactivate the user.
                       Leave empty to keep current.
            role_ids: Comma-separated list of role IDs to assign. Replaces all
                      current roles. Leave empty to keep current.
                      Supplied roles must have identical names, capabilities,
                      and data restrictions on every target; these definitions
                      appear in approval and are rechecked before assignment.
        """
        logger.info("update_user: instance=%s, instances=%s, email=%s", instance, instances, email)

        updates: dict[str, Any] = {}
        if first_name:
            updates["firstName"] = first_name
        if last_name:
            updates["lastName"] = last_name
        try:
            is_active_arg = parse_bool_arg(is_active, "is_active")
        except ValueError as e:
            return format_response(status="error", message=str(e))
        if is_active_arg is not None:
            updates["isActive"] = is_active_arg
        if role_ids:
            updates["roleIds"] = _parse_role_ids(role_ids)

        if not updates:
            return format_response(
                status="error",
                message="No changes specified. Provide at least one of: first_name, last_name, is_active, role_ids.",
            )

        try:
            found, lookup_errors = await _resolve_user_targets(instance, instances, user_id, email)
        except ValueError as e:
            return format_response(status="error", message=str(e))

        if not found:
            return format_response(
                status="error",
                message="User not found on any instance.",
                data={"lookup_errors": lookup_errors},
            )

        user_label = found[next(iter(found))]["email"]
        instance_names = sorted(found.keys())
        count = len(instance_names)
        changes_desc = ", ".join(f"{k}={v!r}" for k, v in updates.items())
        roles = await _capture_role_assignments(instance_names, updates.get("roleIds", []))

        async def _execute() -> dict[str, Any]:
            succeeded: dict[str, str] = {}
            failed: dict[str, str] = {}

            async def _do_update(inst: str) -> tuple[str, str | None, str | None]:
                uid = found[inst]["id"]
                body: dict[str, Any] | None = None
                try:
                    await _verify_role_assignments(inst, roles)
                    current = await _revalidate_user(inst, found[inst])
                    assert current is not None
                    # updateUser accepts only these four fields — sending the
                    # full GET response back includes read-only fields (id,
                    # email, lastLoginTimestamp) and gets rejected.
                    body = {
                        "firstName": current.get("firstName"),
                        "lastName": current.get("lastName"),
                        "isActive": current.get("isActive"),
                        "roleIds": current.get("roleIds"),
                    }
                    body.update(updates)
                    await request_json(inst, "PUT", f"/v1/users/{uid}", json=body)
                    return (inst, None, None)
                except Exception as e:
                    error = str(e) or repr(e)
                if body is None:
                    # The pre-update GET failed — nothing was written, so
                    # there is no applied-anyway state to verify.
                    return (inst, error, None)
                expected = body
                applied, error_out = await _reconcile_write_error(
                    inst, "update_user", error,
                    lambda: _verify_user_state(inst, uid, expected),
                )
                if applied:
                    return (inst, None, error)
                return (inst, error_out, None)

            raw = await asyncio.gather(*[_do_update(inst) for inst in instance_names])
            verified_after_error: dict[str, str] = {}
            for inst, err, recovered_from in raw:
                if err:
                    failed[inst] = err
                else:
                    succeeded[inst] = "updated"
                    if recovered_from:
                        verified_after_error[inst] = recovered_from

            message = f"User '{user_label}' updated on {len(succeeded)}/{count} instances: {changes_desc}"
            if verified_after_error:
                message += (
                    f" ({len(verified_after_error)} returned API errors but the "
                    f"update verifiably applied — see verified_after_error)"
                )
            result: dict[str, Any] = {
                "status": "success" if not failed else "partial",
                "message": message,
                "succeeded": list(succeeded.keys()),
                "failed": failed,
            }
            if verified_after_error:
                result["verified_after_error"] = verified_after_error
            return result

        desc = (
            f"Update user '{user_label}' (id={found[instance_names[0]]['id']}) on instance '{instance_names[0]}': {changes_desc}"
            if count == 1 else
            f"Update user '{user_label}' on {count} instances ({', '.join(instance_names)}): {changes_desc}"
        )

        return await submit_for_approval(
            tool_name="update_user",
            description=desc,
            parameters={
                "email": user_label,
                "instances": instance_names,
                "instance_count": count,
                "updates": updates,
                **({"role_definitions": [role.preview() for role in roles]} if roles else {}),
            },
            execute=_execute,
            risk_level="medium",
            entry_extras={"lookup_errors": lookup_errors} if lookup_errors else None,
            response_extras={
                "email": user_label,
                "target_instances": instance_names,
                "not_found_on": lookup_errors,
                "requested_changes": updates,
            },
            response_message=(
                f"Approval request sent to Teams for updating user "
                f"'{user_label}' ({changes_desc}) on {count} instance(s). "
                f"Run the watch_command with run_in_background to be "
                f"notified when the approval completes."
            ),
        )

    async def _resolve_transfer_to(
        instance_names: list[str],
        transfer_to: str,
    ) -> dict[str, str]:
        """Resolve a transfer_to email to per-instance user IDs."""
        if not transfer_to or "@" not in transfer_to:
            return {inst: transfer_to for inst in instance_names}

        resolved: dict[str, str] = {}

        async def _lookup(inst: str) -> tuple[str, str]:
            try:
                data = await request_json(
                    inst, "GET", f"/v1/users?email={quote_plus(transfer_to)}&limit=1",
                )
                users = data.get("data", [])
                if users:
                    return (inst, users[0]["id"])
                return (inst, "")
            except Exception:
                return (inst, "")

        results = await asyncio.gather(*[_lookup(inst) for inst in instance_names])
        for inst, uid in results:
            resolved[inst] = uid
        return resolved

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_user(
        instance: str = "",
        instances: str = "",
        user_id: str = "",
        email: str = "",
        transfer_to: str = "",
        delete_content: bool = False,
    ) -> str:
        """[WRITE] Delete a user. Requires human approval via Teams.

        Sends a single approval request to Teams — even when targeting multiple
        instances — and returns immediately with a correlation ID. The deletion
        executes automatically across all targeted instances if approved.
        Use check_approval_status with the correlation_id to check progress.

        Spurious-error guard: on error shapes that don't prove rejection
        (5xx, 400 um1:unknown_error, network timeouts) the user's actual
        state is re-checked before reporting failure; instances where the
        deletion verifiably applied are counted as successes and listed
        under 'verified_after_error' in the result.

        Args:
            instance: Name of a single Sumo Logic instance.
            instances: Comma-separated instance names, or "all" for every
                       registered instance. Use with 'email' to delete a user
                       across multiple instances in one approval.
            user_id: The user's unique identifier (single-instance only).
            email: The user's email address. Required for multi-instance calls.
            transfer_to: Email address or user ID to transfer content to.
                         If an email is given, it is resolved to the correct
                         user ID on each instance automatically. If empty and
                         delete_content is false, content transfers to the
                         executing user.
            delete_content: If true, permanently delete the user's content
                            instead of transferring it. WARNING: irreversible.
        """
        logger.info("delete_user: instance=%s, instances=%s, email=%s", instance, instances, email)
        try:
            found, lookup_errors = await _resolve_user_targets(instance, instances, user_id, email)
        except ValueError as e:
            return format_response(status="error", message=str(e))

        if not found:
            return format_response(
                status="error",
                message="User not found on any instance.",
                data={"lookup_errors": lookup_errors},
            )

        user_label = found[next(iter(found))]["email"]
        instance_names = sorted(found.keys())
        count = len(instance_names)

        if count > 1 and transfer_to and "@" not in transfer_to:
            return format_response(
                status="error",
                message=(
                    f"transfer_to='{transfer_to}' looks like a user ID, but user IDs "
                    f"are instance-specific — reusing one across {count} instances "
                    f"would transfer content to the wrong user. Provide the "
                    f"recipient's email address instead."
                ),
            )

        async def _execute() -> dict[str, Any]:
            transfer_map = await _resolve_transfer_to(instance_names, transfer_to)
            succeeded: dict[str, str] = {}
            failed: dict[str, str] = {}

            async def _do_delete(inst: str) -> tuple[str, str | None, str | None]:
                uid = found[inst]["id"]
                path = f"/v1/users/{uid}"
                params: list[str] = []
                inst_transfer_to = transfer_map.get(inst, "")
                if inst_transfer_to:
                    params.append(f"transferTo={inst_transfer_to}")
                elif transfer_to and "@" in transfer_to:
                    return (inst, f"Transfer-to user '{transfer_to}' not found on this instance", None)
                if delete_content:
                    params.append("deleteContent=true")
                if params:
                    path += "?" + "&".join(params)
                try:
                    if await _revalidate_user(inst, found[inst], deleting=True) is None:
                        return inst, None, "User already absent at pre-delete identity check"
                except Exception as e:
                    return inst, str(e), None
                try:
                    resp = await request(inst, "DELETE", path)
                    if resp.status_code == 404:
                        # The user resolved moments ago but is gone now —
                        # the intended state (e.g. a retry after a spurious
                        # error). Confirm with a read-back and count as
                        # success rather than failing a delete that has
                        # nothing left to do.
                        if await _verify_user_absent(inst, uid):
                            return (inst, None, "HTTP 404 — user already absent")
                        error = f"HTTP {resp.status_code}: {resp.text[:500]}"
                    elif resp.status_code >= 400:
                        error = f"HTTP {resp.status_code}: {resp.text[:500]}"
                    else:
                        return (inst, None, None)
                except Exception as e:
                    error = str(e) or repr(e)
                applied, error_out = await _reconcile_write_error(
                    inst, "delete_user", error,
                    lambda: _verify_user_absent(inst, uid),
                )
                if applied:
                    return (inst, None, error)
                return (inst, error_out, None)

            raw = await asyncio.gather(*[_do_delete(inst) for inst in instance_names])
            verified_after_error: dict[str, str] = {}
            for inst, err, recovered_from in raw:
                if err:
                    failed[inst] = err
                else:
                    succeeded[inst] = "deleted"
                    if recovered_from:
                        verified_after_error[inst] = recovered_from

            message = f"User '{user_label}' deleted from {len(succeeded)}/{count} instances."
            if verified_after_error:
                message += (
                    f" {len(verified_after_error)} of those returned API errors "
                    f"but the deletion verifiably applied (see verified_after_error)."
                )
            result: dict[str, Any] = {
                "status": "success" if not failed else "partial",
                "message": message,
                "succeeded": list(succeeded.keys()),
                "failed": failed,
            }
            if verified_after_error:
                result["verified_after_error"] = verified_after_error
            return result

        desc = (
            f"Delete user '{user_label}' (id={found[instance_names[0]]['id']}) from instance '{instance_names[0]}'."
            if count == 1 else
            f"Delete user '{user_label}' from {count} instances: {', '.join(instance_names)}."
        )
        if delete_content:
            desc += " All user content will be PERMANENTLY DELETED."
        elif transfer_to:
            desc += f" Content will be transferred to '{transfer_to}'."
        else:
            desc += " Content will be transferred to the executing user."

        # Irreversible: user deletion has no soft-delete — the user record is
        # gone and owned content is transferred or deleted.
        return await submit_for_approval(
            tool_name="delete_user",
            description=desc,
            parameters={
                "email": user_label,
                "instances": instance_names,
                "instance_count": count,
                "transfer_to": transfer_to or "(executing user)",
                "delete_content": delete_content,
            },
            execute=_execute,
            entry_extras={"lookup_errors": lookup_errors} if lookup_errors else None,
            response_extras={
                "email": user_label,
                "target_instances": instance_names,
                "target_instance_count": count,
                "not_found_on": lookup_errors,
                "transfer_to": transfer_to or "(executing user)",
                "delete_content": delete_content,
            },
            response_message=(
                f"Approval request sent to Teams for deleting user "
                f"'{user_label}' from {count} instance(s). "
                f"Run the watch_command with run_in_background to be "
                f"notified when the approval completes."
            ),
        )
