"""Content permissions management tools.

Uses the Sumo Logic Content Permissions API (/v2/content/{id}/permissions)
to view and modify sharing on library content items.
"""

from __future__ import annotations

import logging

from mcp.server.fastmcp import FastMCP

from ..client import request_json
from ..util import format_response, safe_id, tool_safe, write_tool
from ..util import fanout_requires, identity_guard, label_content_path
from ..multi import multi_instance
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)

_ASYNC_FOLDER_PATHS = {"adminRecommended", "global"}


async def _resolve_content_id(instance: str, content_id: str) -> str:
    """Resolve special content IDs like 'adminRecommended' to real hex IDs."""
    if content_id not in _ASYNC_FOLDER_PATHS:
        safe_id(content_id, "content_id")
        return content_id

    from .scheduled_searches import _resolve_async_folder_id
    return await _resolve_async_folder_id(instance, content_id)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_content_permissions(
        instance: str,
        content_id: str,
        explicit_only: bool = False,
        admin_mode: bool = True,
    ) -> str:
        """[READ] Get permissions on a content item.

        Returns explicit and implicit permission assignments showing
        which users, roles, or the org have access.

        Use content_id="adminRecommended" to check the Admin Recommended
        folder (resolves the real ID automatically).

        Args:
            instance: Name of the registered Sumo Logic instance.
            content_id: The content item's ID, or "adminRecommended"/"global".
            explicit_only: If true, return only explicitly assigned permissions.
            admin_mode: Use admin mode (required for Admin Recommended content).
        """
        resolved_id = await _resolve_content_id(instance, content_id)
        headers = {"isAdminMode": "true"} if admin_mode else {}
        params = "?explicitOnly=true" if explicit_only else ""
        data = await request_json(
            instance, "GET",
            f"/v2/content/{resolved_id}/permissions{params}",
            headers=headers,
        )
        explicit = data.get("explicitPermissions", [])
        implicit = data.get("implicitPermissions", [])

        summary = {}
        for p in explicit + implicit:
            key = f"{p.get('sourceType')}:{p.get('sourceId')}"
            summary.setdefault(key, []).append(p.get("permissionName"))

        return format_response(data={
            "content_id": resolved_id,
            "explicit_permissions": explicit,
            "implicit_permissions": implicit,
            "summary": summary,
        })

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("content_id", "/v2/content/{content_id}/path", label_content_path)
    @fanout_requires(forbid=("source_id",))
    @write_tool
    async def add_content_permissions(
        instance: str,
        content_id: str,
        source_type: str,
        source_id: str,
        permission_name: str = "View",
        admin_mode: bool = True,
        notify: bool = False,
        notification_message: str = "",
    ) -> str:
        """[WRITE] Add a permission to a content item. Requires confirmation before execution.

        Use source_type="org" with the org ID from /v1/account/contract
        to share with the entire organization.

        Use content_id="adminRecommended" to target the Admin Recommended
        folder (resolves the real ID automatically).

        Args:
            instance: Name of the registered Sumo Logic instance.
            content_id: The content item's ID, or "adminRecommended"/"global".
            source_type: Permission target type — "user", "role", or "org".
            source_id: ID of the user, role, or org to grant access to.
            permission_name: Permission level — View, GrantView, Edit,
                GrantEdit, Manage, or GrantManage. Default "View".
            admin_mode: Use admin mode (required for Admin Recommended content).
            notify: Whether to notify affected users.
            notification_message: Message to include in notification.
        """
        logger.info(
            "add_content_permissions: instance=%s, content=%s, %s:%s -> %s",
            instance, content_id, source_type, source_id, permission_name,
        )
        resolved_id = await _resolve_content_id(instance, content_id)
        headers = {"isAdminMode": "true"} if admin_mode else {}
        payload = {
            "contentPermissionAssignments": [{
                "permissionName": permission_name,
                "sourceType": source_type,
                "sourceId": source_id,
                "contentId": resolved_id,
            }],
            "notifyRecipients": notify,
            "notificationMessage": notification_message,
        }
        data = await request_json(
            instance, "PUT",
            f"/v2/content/{resolved_id}/permissions/add",
            json=payload, headers=headers,
        )
        return format_response(
            data=data,
            message=f"Added {permission_name} for {source_type}:{source_id} on {instance}.",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("content_id", "/v2/content/{content_id}/path", label_content_path)
    @fanout_requires(forbid=("source_id",))
    @write_tool
    async def remove_content_permissions(
        instance: str,
        content_id: str,
        source_type: str,
        source_id: str,
        permission_name: str = "View",
        admin_mode: bool = True,
    ) -> str:
        """[WRITE] Remove a permission from a content item. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            content_id: The content item's ID, or "adminRecommended"/"global".
            source_type: Permission target type — "user", "role", or "org".
            source_id: ID of the user, role, or org to revoke access from.
            permission_name: Permission level to remove — View, GrantView,
                Edit, GrantEdit, Manage, or GrantManage. Default "View".
            admin_mode: Use admin mode (required for Admin Recommended content).
        """
        logger.info(
            "remove_content_permissions: instance=%s, content=%s, %s:%s -x- %s",
            instance, content_id, source_type, source_id, permission_name,
        )
        resolved_id = await _resolve_content_id(instance, content_id)
        headers = {"isAdminMode": "true"} if admin_mode else {}
        payload = {
            "contentPermissionAssignments": [{
                "permissionName": permission_name,
                "sourceType": source_type,
                "sourceId": source_id,
                "contentId": resolved_id,
            }],
            "notifyRecipients": False,
            "notificationMessage": "",
        }
        data = await request_json(
            instance, "PUT",
            f"/v2/content/{resolved_id}/permissions/remove",
            json=payload, headers=headers,
        )
        return format_response(
            data=data,
            message=f"Removed {permission_name} for {source_type}:{source_id} on {instance}.",
        )
