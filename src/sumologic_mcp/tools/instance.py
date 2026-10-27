"""Instance management tools."""

from __future__ import annotations

import logging

from mcp.server.fastmcp import FastMCP

from ..config import Instance, registry
from ..client import detect_base_url, validate_credentials, DEPLOYMENT_URLS
from ..util import format_response, tool_safe, write_tool
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @write_tool
    async def register_instance(
        name: str,
        access_id: str,
        access_key: str,
        deployment: str = "",
        instance_type: str = "child",
    ) -> str:
        """[WRITE] Register a Sumo Logic instance with credentials. Requires confirmation before execution.

        If deployment is not specified, auto-detects the correct regional
        endpoint by probing with the provided credentials.

        Args:
            name: A friendly name for this instance (e.g. "acme-corp", "my-org").
            access_id: Sumo Logic Access ID.
            access_key: Sumo Logic Access Key.
            deployment: Optional deployment region (us1, us2, eu, au, de, jp, ca, kr, ch, fed).
                        If omitted, auto-detects.
            instance_type: "child" (default) or "parent". Parent instances are
                           excluded from instances="all" fan-outs and can use
                           org management tools. Typically only one parent exists.
        """
        logger.info("Registering instance %r (deployment=%s, type=%s)", name, deployment or "auto-detect", instance_type)
        if instance_type not in ("child", "parent"):
            return format_response(
                status="error",
                message=f"instance_type must be 'child' or 'parent', got '{instance_type}'.",
            )

        # If instance already exists with the same credentials, validate and return early.
        # Both access_id AND access_key must match — re-registering with a rotated
        # key must not silently keep the old key.
        existing = registry.find_by_name(name)
        if (existing and existing.access_id == access_id and existing.access_key == access_key
                and existing.instance_type == instance_type
                and (not deployment or existing.deployment == deployment)):
            if await validate_credentials(name):
                logger.info("Instance %r already registered with valid credentials — skipping", name)
                return format_response(
                    data={
                        "name": existing.name,
                        "deployment": existing.deployment,
                        "base_url": existing.base_url,
                        "instance_type": existing.instance_type,
                    },
                    message=f"Instance '{name}' is already registered (deployment: {existing.deployment}, type: {existing.instance_type}).",
                )
            logger.warning("Instance %r has stale credentials — re-registering", name)

        # Check for exact name collision
        existing_names = registry.list_names()
        for existing_name in existing_names:
            if existing_name.lower() == name.lower() and existing_name != name:
                return format_response(
                    status="error",
                    message=(
                        f"An instance with a similar name already exists: '{existing_name}'. "
                        f"Remove it first or use the same name to update it."
                    ),
                )

        # Check for duplicate credentials under a different name
        dup = registry.find_by_credentials(access_id)
        if dup and dup.name.lower() != name.lower():
            return format_response(
                status="error",
                message=(
                    f"These credentials (access_id={access_id}) are already registered "
                    f"under instance '{dup.name}'. Remove it first or reuse that name."
                ),
            )

        if instance_type == "parent":
            existing_parents = registry.get_parent_names()
            if existing_parents:
                logger.warning(
                    "Registering parent instance %r but parent(s) already exist: %s",
                    name, existing_parents,
                )

        if deployment:
            if deployment not in DEPLOYMENT_URLS:
                return format_response(
                    status="error",
                    message=(
                        f"Unknown deployment '{deployment}'. "
                        f"Valid deployments: {', '.join(DEPLOYMENT_URLS)}. "
                        f"Omit 'deployment' to auto-detect."
                    ),
                )
            base_url = DEPLOYMENT_URLS[deployment]
            detected_deployment = deployment
        else:
            base_url, detected_deployment = await detect_base_url(access_id, access_key)

        inst = Instance(
            name=name,
            access_id=access_id,
            access_key=access_key,
            deployment=detected_deployment,
            base_url=base_url,
            instance_type=instance_type,
        )

        # Auto-detect already proved the credentials work; an explicit deployment
        # skips that probe, so validate before persisting.
        if deployment and not await validate_credentials(inst):
            return format_response(
                status="error",
                message=(
                    f"Credential validation failed for instance '{name}' on "
                    f"deployment '{deployment}'. Check the access_id/access_key "
                    f"and that '{deployment}' is the correct region. Instance "
                    f"was not saved."
                ),
            )

        registry.commit_validated(inst, expected=existing)

        logger.info("Instance %r registered: deployment=%s, base_url=%s, type=%s", name, detected_deployment, base_url, instance_type)
        return format_response(
            data={
                "name": name,
                "deployment": detected_deployment,
                "base_url": base_url,
                "instance_type": instance_type,
            },
            message=f"Instance '{name}' registered successfully (deployment: {detected_deployment}, type: {instance_type}).",
        )

    @mcp.tool()
    async def list_instances() -> str:
        """[READ] List all registered Sumo Logic instances.

        Shows instance names and deployment regions. Never shows credentials.
        """
        instances = registry.list_all()
        if not instances:
            return format_response(
                data=[],
                message="No instances registered. Use register_instance to add one.",
            )
        return format_response(data=instances)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @write_tool
    async def remove_instance(name: str) -> str:
        """[WRITE] Remove a registered Sumo Logic instance by name. Requires confirmation before execution.

        Args:
            name: The name of the instance to remove.
        """
        if registry.remove_persisted(name):
            logger.info("Instance %r removed", name)
            return format_response(message=f"Instance '{name}' removed.")
        logger.warning("Attempted to remove non-existent instance %r", name)
        return format_response(status="error", message=f"Instance '{name}' not found.")
