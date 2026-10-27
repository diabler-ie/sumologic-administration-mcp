"""CSE Entity tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_cse
from ..cache import store_and_profile
from ..util import format_response, label_entity, safe_id, tool_safe, write_tool
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, verify_identity, label_fetcher,
)
from .cse_common import _API_SAFE_Q_FIELDS_ENTITIES, _build_query_string, _normalize_q_filter

logger = logging.getLogger(__name__)


async def _capture_entity(
    target_names: list[str], entity_id: str,
) -> tuple[Any, dict[str, str], str | None]:
    """Resolve what ``entity_id`` names on every target; returns
    ``(fetch_label, approved_labels, error)``."""
    fetch = label_fetcher(f"/sec/v1/entities/{entity_id}", label_entity)
    approved, error = await capture_identities(
        target_names, fetch, what=f"entity {entity_id}", must_agree=True,
    )
    return fetch, approved, error


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_entities(
        instance: str,
        q: str = "",
        max_results: int = 100,
    ) -> str:
        """[READ] List CSE entities with optional query filter.

        The q DSL is normalized before sending: field names are canonicalized
        (e.g. `hostname` → `hostname`, `activityscore` → `activityScore`) and
        plain string values are auto-quoted. Unknown field names are dropped
        with a warning.

        Valid fields: activityScore, criticality, hasIndicator, hostname, id,
        ip, lastSeen, recentSignalSeverity, reputation, sensorZone, tag, type,
        username, value, whitelisted.

        Args:
            instance: Name of the registered Sumo Logic instance.
            q: Search DSL query. Examples: 'type:"_ip"', 'hostname:"web-01"',
                'activityScore:>5', 'criticality:in("High","Medium")'. Optional.
            max_results: Max entities to return. Default 100.
        """
        api_q, extra, error = _normalize_q_filter(q, _API_SAFE_Q_FIELDS_ENTITIES)
        if error:
            return format_response(status="error", message=error)
        params = _build_query_string({"q": api_q})
        path = f"/sec/v1/entities?{params}" if params else "/sec/v1/entities"
        result = await paginate_cse(instance, path, max_items=max_results)
        return store_and_profile(
            result.items, f"entities:{instance}",
            truncated=result.truncated, extra=extra,
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_entity(instance: str, entity_id: str) -> str:
        """[READ] Get entity details including activity score and related signals.

        Args:
            instance: Name of the registered Sumo Logic instance.
            entity_id: The entity's ID.
        """
        safe_id(entity_id, "entity_id")
        data = await request_json(instance, "GET", f"/sec/v1/entities/{entity_id}")
        entity = data.get("data", data)
        return format_response(data=entity)

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_entity_criticality(
        instance: str,
        entity_id: str,
        criticality: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Set the criticality level for an entity. Requires Teams approval.

        The entity (name and type) is resolved on every target before the
        approval card is sent, a fan-out is refused when the ID names
        different entities across targets, and the entity is re-verified
        immediately before each write; one that changed or vanished while
        the card waited lands in the per-instance errors map.

        Args:
            instance: Name of the registered Sumo Logic instance.
            entity_id: The entity's ID.
            criticality: Criticality label. Labels are configured per-instance
                in CSE Settings > Criticality. Check existing entity criticalities
                or the CSE UI for valid values on the target instance.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(entity_id, "entity_id")
        target_names = _resolve_targets(instance, instances)
        fetch_entity, approved, ident_error = await _capture_entity(target_names, entity_id)
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected = approved[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(
                name, fetch_entity, approved[name], what=f"entity {entity_id}",
                tool_name="update_entity_criticality",
            )
            resp = await request(
                name, "PUT",
                f"/sec/v1/entities/{entity_id}/criticality",
                json={"criticality": criticality},
            )
            ensure_success(resp)
            logger.info("Entity %s (%s) criticality set to %r on %s", entity_id, expected, criticality, name)
            return resp.json()

        return await multi_instance_write(
            tool_name="update_entity_criticality",
            action_summary=f"update_entity_criticality({entity_id} '{expected}', {criticality!r})",
            parameters={
                "entity_id": entity_id, "entity": expected, "criticality": criticality,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"entity_id": entity_id, "criticality": criticality},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_entity_tags(
        instance: str,
        entity_id: str,
        tags: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Replace all tags on an entity. Requires Teams approval.

        The entity (name and type) is resolved on every target before the
        approval card is sent, a fan-out is refused when the ID names
        different entities across targets, and the entity is re-verified
        immediately before each write; one that changed or vanished while
        the card waited lands in the per-instance errors map.

        Args:
            instance: Name of the registered Sumo Logic instance.
            entity_id: The entity's ID.
            tags: JSON array of tag strings (e.g. '["critical-asset", "pci-scope"]').
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(entity_id, "entity_id")
        try:
            parsed_tags = json.loads(tags)
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in tags: {e}")
        target_names = _resolve_targets(instance, instances)
        fetch_entity, approved, ident_error = await _capture_entity(target_names, entity_id)
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected = approved[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(
                name, fetch_entity, approved[name], what=f"entity {entity_id}",
                tool_name="update_entity_tags",
            )
            resp = await request(
                name, "PUT",
                f"/sec/v1/entities/{entity_id}/tags",
                json={"tags": parsed_tags},
            )
            ensure_success(resp)
            logger.info("Entity %s (%s) tags updated on %s", entity_id, expected, name)
            return resp.json()

        return await multi_instance_write(
            tool_name="update_entity_tags",
            action_summary=f"update_entity_tags({entity_id} '{expected}', {parsed_tags})",
            parameters={
                "entity_id": entity_id, "entity": expected, "tags": parsed_tags,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"entity_id": entity_id, "tags": parsed_tags},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def suppress_entity(
        instance: str,
        entity_id: str,
        suppressed: bool = True,
        instances: str = "",
    ) -> str:
        """[WRITE] Suppress or unsuppress an entity. Requires Teams approval.

        The entity (name and type) is resolved on every target before the
        approval card is sent, a fan-out is refused when the ID names
        different entities across targets, and the entity is re-verified
        immediately before each write; one that changed or vanished while
        the card waited lands in the per-instance errors map.

        Args:
            instance: Name of the registered Sumo Logic instance.
            entity_id: The entity's ID.
            suppressed: True to suppress, False to unsuppress. Default True.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(entity_id, "entity_id")
        target_names = _resolve_targets(instance, instances)
        action = "suppress" if suppressed else "unsuppress"
        fetch_entity, approved, ident_error = await _capture_entity(target_names, entity_id)
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected = approved[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(
                name, fetch_entity, approved[name], what=f"entity {entity_id}",
                tool_name="suppress_entity",
            )
            resp = await request(
                name, "PUT",
                f"/sec/v1/entities/{entity_id}/suppressed",
                json={"suppressed": suppressed},
            )
            ensure_success(resp)
            logger.info("Entity %s (%s) %sed on %s", entity_id, expected, action, name)
            return resp.json()

        return await multi_instance_write(
            tool_name="suppress_entity",
            action_summary=f"{action}_entity({entity_id} '{expected}')",
            parameters={
                "entity_id": entity_id, "entity": expected, "suppressed": suppressed,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"entity_id": entity_id, "suppressed": suppressed},
        )
