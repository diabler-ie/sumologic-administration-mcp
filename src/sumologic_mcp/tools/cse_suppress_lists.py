"""CSE Suppress List tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_cse
from ..cache import store_and_profile
from ..util import format_response, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_cse_name, label_match_list_item
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, verify_identity, label_fetcher,
)
from ..approval import confirm_with_user
from .cse_common import _API_SAFE_Q_FIELDS_LIST_ITEMS, _build_query_string, _normalize_q_filter

logger = logging.getLogger(__name__)

# The CSE API caps the number of items accepted per add-items request.
_ITEM_BATCH_SIZE = 100


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_suppress_lists(instance: str, max_results: int = 100) -> str:
        """[READ] List all suppression lists.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max lists to return. Default 100.
        """
        result = await paginate_cse(instance, "/sec/v1/suppress-lists", max_items=max_results)
        return store_and_profile(result.items, f"suppress_lists:{instance}", truncated=result.truncated)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_suppress_list(instance: str, suppress_list_id: str) -> str:
        """[READ] Get a suppression list by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            suppress_list_id: The suppress list's ID.
        """
        safe_id(suppress_list_id, "suppress_list_id")
        data = await request_json(instance, "GET", f"/sec/v1/suppress-lists/{suppress_list_id}")
        return format_response(data=data.get("data", data))

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_suppress_list(
        instance: str,
        name: str,
        target_column: str,
        description: str = "",
        default_ttl: int = 0,
    ) -> str:
        """[WRITE] Create a suppression list. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the suppress list.
            target_column: The record field this list targets. Values: "Ip",
                           "SrcIp", "DstIp", "Hostname", "Username", "Domain",
                           "FileHash", "Url", "Email", "Process", "Mac".
            description: Description of the suppress list. Optional.
            default_ttl: Default time-to-live in seconds for new items (0 = no expiry). Optional.
        """
        logger.info("create_suppress_list: instance=%s, name=%r, target=%s", instance, name, target_column)
        fields: dict[str, Any] = {"name": name, "targetColumn": target_column}
        if description:
            fields["description"] = description
        if default_ttl:
            fields["defaultTtl"] = default_ttl
        resp = await request(
            instance, "POST", "/sec/v1/suppress-lists",
            json={"fields": fields},
        )
        ensure_success(resp)
        logger.info("Suppress list %r created", name)
        return format_response(data=resp.json(), message=f"Suppress list '{name}' created.")

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_suppress_list(
        instance: str,
        suppress_list_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a suppression list. Requires Teams approval.

        IMPORTANT: Suppress list IDs are NOT portable across instances — the
        same ID may name a different list elsewhere. The list's name is
        resolved on every target before the approval card is sent (so the
        approver sees what the ID names), a fan-out is refused when the ID
        names different lists across targets, and the name is re-verified
        immediately before each delete; a list that vanished while the card
        waited reports a no-op.

        Args:
            instance: Name of the registered Sumo Logic instance.
            suppress_list_id: The suppress list's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(suppress_list_id, "suppress_list_id")
        target_names = _resolve_targets(instance, instances)
        fetch_name = label_fetcher(f"/sec/v1/suppress-lists/{suppress_list_id}", label_cse_name)
        what = f"suppress list {suppress_list_id}"

        # Identity capture on EVERY target before the card, single-instance
        # included: the approver sees what the ID names, a fan-out is
        # refused when the ID names different lists across targets, and the
        # apply-time re-check guards the human-paced wait.
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=what, must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_name = approved_names[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_name, approved_names[name], what=what,
                tool_name="delete_suppress_list", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/sec/v1/suppress-lists/{suppress_list_id}")
            ensure_success(resp)
            logger.info("Suppress list %s ('%s') deleted on %s", suppress_list_id, expected_name, name)
            return {"status": "success", "name": expected_name}

        return await multi_instance_write(
            tool_name="delete_suppress_list",
            action_summary=f"delete_suppress_list({suppress_list_id} '{expected_name}')",
            parameters={
                "suppress_list_id": suppress_list_id, "name": expected_name,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"suppress_list_id": suppress_list_id},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("suppress_list_id", "/sec/v1/suppress-lists/{suppress_list_id}", label_cse_name)
    @write_tool
    async def add_suppress_list_items(
        instance: str,
        suppress_list_id: str,
        items: str,
    ) -> str:
        """[WRITE] Add items to a suppression list. Requires confirmation before execution.

        Items are sent in batches of 100 (the CSE API caps items per
        request). Batches are POSTed sequentially; a failing batch is
        reported with the API's reason and does not stop later batches.

        Args:
            instance: Name of the registered Sumo Logic instance.
            suppress_list_id: The suppress list's ID.
            items: JSON array of items, each with "value" (required), "active" (required bool),
                   "description" (required), and optional "expiration" (ISO 8601 datetime).
                   Example: '[{"value": "10.0.0.1", "active": true, "description": "Lab server"}]'
        """
        logger.info("add_suppress_list_items: instance=%s, list=%s", instance, suppress_list_id)
        safe_id(suppress_list_id, "suppress_list_id")
        parsed_items = json.loads(items)
        batches = [
            parsed_items[i:i + _ITEM_BATCH_SIZE]
            for i in range(0, len(parsed_items), _ITEM_BATCH_SIZE)
        ]
        items_added = 0
        batch_errors: list[dict[str, Any]] = []
        for batch_num, batch in enumerate(batches, start=1):
            try:
                resp = await request(
                    instance, "POST",
                    f"/sec/v1/suppress-lists/{suppress_list_id}/items",
                    json={"items": batch},
                )
                ensure_success(resp)
                items_added += len(batch)
            except Exception as e:
                logger.error(
                    "add_suppress_list_items batch %d/%d failed on %s: %s",
                    batch_num, len(batches), instance, e,
                )
                batch_errors.append({
                    "batch": batch_num, "item_count": len(batch), "error": str(e),
                })
        logger.info(
            "Added %d/%d items to suppress list %s in %d batch(es)",
            items_added, len(parsed_items), suppress_list_id, len(batches),
        )
        data: dict[str, Any] = {
            "items_added": items_added,
            "items_total": len(parsed_items),
            "batches": len(batches),
        }
        if batch_errors:
            data["batch_errors"] = batch_errors
            return format_response(
                status="error" if items_added == 0 else "partial",
                data=data,
                message=(
                    f"{items_added} of {len(parsed_items)} items added to suppress "
                    f"list {suppress_list_id}; {len(batch_errors)} of {len(batches)} "
                    f"batch(es) failed."
                ),
            )
        return format_response(
            data=data,
            message=f"{items_added} items added to suppress list in {len(batches)} batch(es).",
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_suppress_list_items(
        instance: str,
        list_ids: str = "",
        q: str = "",
        value: str = "",
        max_results: int = 100,
    ) -> str:
        """[READ] List items across suppression lists with optional filters.

        The q DSL is normalized before sending: field names are canonicalized
        and plain string values are auto-quoted. Unknown field names are
        dropped with a warning.

        Valid q fields: active, created, description, expirationDate, id,
        listName, targetColumn, value.

        Args:
            instance: Name of the registered Sumo Logic instance.
            list_ids: Comma-separated suppress list IDs to filter by. Optional.
            q: Search DSL query. Examples: 'listName:"scanner_ips"',
                'active:true', 'value:"10.0.0.1"'. Optional.
            value: Filter by exact value (separate from q). Optional.
            max_results: Max items to return. Default 100.
        """
        api_q, extra, error = _normalize_q_filter(q, _API_SAFE_Q_FIELDS_LIST_ITEMS)
        if error:
            return format_response(status="error", message=error)
        params = _build_query_string({
            "q": api_q,
            "value": value,
        })
        if list_ids:
            for lid in list_ids.split(","):
                params += f"&listIds={lid.strip()}" if params else f"listIds={lid.strip()}"
        path = f"/sec/v1/suppress-list-items?{params}" if params else "/sec/v1/suppress-list-items"
        result = await paginate_cse(instance, path, max_items=max_results)
        return store_and_profile(
            result.items, f"suppress_list_items:{instance}",
            truncated=result.truncated, extra=extra,
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_suppress_list_item(
        instance: str,
        item_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete an item from a suppression list. Requires Teams approval.

        IMPORTANT: Item IDs are NOT portable across instances. The item
        ("value in listName") is resolved on every target before the
        approval card is sent, a fan-out is refused when the ID names
        different items across targets, and the item is re-verified
        immediately before each delete; an item that vanished while the
        card waited reports a no-op.

        Args:
            instance: Name of the registered Sumo Logic instance.
            item_id: The suppress list item's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(item_id, "item_id")
        target_names = _resolve_targets(instance, instances)
        # Suppress-list items share the match-list item shape (value, listName).
        fetch_item = label_fetcher(f"/sec/v1/suppress-list-items/{item_id}", label_match_list_item)
        what = f"suppress list item {item_id}"

        approved_items, ident_error = await capture_identities(
            target_names, fetch_item, what=what, must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_item = approved_items[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_item, approved_items[name], what=what,
                tool_name="delete_suppress_list_item", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/sec/v1/suppress-list-items/{item_id}")
            ensure_success(resp)
            logger.info("Suppress list item %s (%s) deleted on %s", item_id, expected_item, name)
            return {"status": "success", "item": expected_item}

        return await multi_instance_write(
            tool_name="delete_suppress_list_item",
            action_summary=f"delete_suppress_list_item({item_id} '{expected_item}')",
            parameters={"item_id": item_id, "item": expected_item, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"item_id": item_id},
        )