"""CSE Match List tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_cse
from ..cache import store_and_profile
from ..util import format_response, parse_id_list, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_cse_name, label_match_list_item
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, verify_identity, label_fetcher, MAX_IDENTITY_LOOKUPS,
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
    async def list_match_lists(
        instance: str,
        max_results: int = 100,
        sort: str = "name",
        sort_dir: str = "ASC",
    ) -> str:
        """[READ] List all match lists.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max lists to return. Default 100.
            sort: Sort field. Default "name".
            sort_dir: Sort direction, ASC or DESC. Default ASC.
        """
        params = _build_query_string({"sort": sort, "sortDir": sort_dir})
        path = f"/sec/v1/match-lists?{params}" if params else "/sec/v1/match-lists"
        result = await paginate_cse(instance, path, max_items=max_results)
        return store_and_profile(result.items, f"match_lists:{instance}", truncated=result.truncated)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_match_list(instance: str, match_list_id: str) -> str:
        """[READ] Get a match list by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            match_list_id: The match list's ID.
        """
        safe_id(match_list_id, "match_list_id")
        data = await request_json(instance, "GET", f"/sec/v1/match-lists/{match_list_id}")
        return format_response(data=data.get("data", data))

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_match_list(
        instance: str,
        name: str,
        target_column: str,
        description: str = "",
        default_ttl: int = 0,
    ) -> str:
        """[WRITE] Create a match list. Requires confirmation before execution.

        Match lists are used to enrich CSE records and drive rule logic. When a
        record field value matches an item in the list, the list name appears in
        the record's listMatches field.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the match list (e.g. "corporate_egress_ips").
            target_column: The record field this list targets. Valid values:
                           "Hostname", "Username", "Domain", "Url", "FileHash",
                           "Ip", "SrcIp", "DstIp", "Asn", "SrcAsn", "DstAsn",
                           "Isp", "SrcIsp", "DstIsp", "Org", "SrcOrg", "DstOrg".
                           Note: the CSE API rejects other values (e.g. "Process",
                           "Email", "Mac") with 400. For service-name / process /
                           command-line lists, use "Hostname" — this is the
                           convention CSE built-in rules expect (e.g. the OOTB
                           verified_command_lines and verified_applications lists
                           use Hostname even though their contents are not
                           hostnames). listMatches is populated by name for
                           rules that reference the list, regardless of
                           targetColumn.
            description: Description of the match list. Optional.
            default_ttl: Default time-to-live in seconds for new items added via
                         the UI (0 = no expiry). Not enforced for API-added items.
                         Optional.
        """
        logger.info("create_match_list: instance=%s, name=%r, target=%s", instance, name, target_column)
        fields: dict[str, Any] = {
            "name": name,
            "targetColumn": target_column,
            "active": True,
        }
        if description:
            fields["description"] = description
        if default_ttl:
            fields["defaultTtl"] = default_ttl
        resp = await request(
            instance, "POST", "/sec/v1/match-lists",
            json={"fields": fields},
        )
        if resp.status_code >= 400:
            body = resp.text
            logger.error("create_match_list %r failed (%d): %s", name, resp.status_code, body)
            return format_response(status="error", message=f"HTTP {resp.status_code}: {body}")
        logger.info("Match list %r created", name)
        return format_response(data=resp.json(), message=f"Match list '{name}' created.")

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("match_list_id", "/sec/v1/match-lists/{match_list_id}", label_cse_name)
    @write_tool
    async def update_match_list(
        instance: str,
        match_list_id: str,
        description: str,
        active: bool = True,
        default_ttl: int | None = None,
    ) -> str:
        """[WRITE] Update a match list's description, active status, or default TTL. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            match_list_id: The match list's ID.
            description: Updated description for the match list.
            active: Whether the match list is active. Default True.
            default_ttl: Default time-to-live in seconds for new items. Leave
                         as None to keep the list's current TTL; pass 0
                         explicitly to set "no expiry". Optional.
        """
        logger.info("update_match_list: instance=%s, id=%s", instance, match_list_id)
        safe_id(match_list_id, "match_list_id")
        fields: dict[str, Any] = {
            "description": description,
            "active": active,
        }
        if default_ttl is not None:
            fields["defaultTtl"] = default_ttl
        resp = await request(
            instance, "PUT", f"/sec/v1/match-lists/{match_list_id}",
            json={"fields": fields},
        )
        ensure_success(resp)
        logger.info("Match list %s updated", match_list_id)
        return format_response(data=resp.json(), message=f"Match list {match_list_id} updated.")

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_match_list(
        instance: str,
        match_list_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a match list. Requires Teams approval.

        IMPORTANT: Match list IDs are NOT portable across instances — the
        same ID may name a different list elsewhere. The list's name is
        resolved on every target before the approval card is sent (so the
        approver sees what the ID names), a fan-out is refused when the ID
        names different lists across targets, and the name is re-verified
        immediately before each delete; a list that vanished while the card
        waited reports a no-op.

        Args:
            instance: Name of the registered Sumo Logic instance.
            match_list_id: The match list's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(match_list_id, "match_list_id")
        target_names = _resolve_targets(instance, instances)
        fetch_name = label_fetcher(f"/sec/v1/match-lists/{match_list_id}", label_cse_name)
        what = f"match list {match_list_id}"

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
                tool_name="delete_match_list", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/sec/v1/match-lists/{match_list_id}")
            ensure_success(resp)
            logger.info("Match list %s ('%s') deleted on %s", match_list_id, expected_name, name)
            return {"status": "success", "name": expected_name}

        return await multi_instance_write(
            tool_name="delete_match_list",
            action_summary=f"delete_match_list({match_list_id} '{expected_name}')",
            parameters={
                "match_list_id": match_list_id, "name": expected_name,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"match_list_id": match_list_id},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_custom_match_list_columns(instance: str) -> str:
        """[READ] List custom match list columns.

        Custom columns expand the set of record fields a match list can
        target beyond the 17 built-in targetColumn values. Each is a named
        alias for one or more underlying record fields (e.g. a 'country_name'
        column might alias dstDevice_ip_countryName, srcDevice_ip_countryName,
        etc.). Once registered, the column name passes as `target_column` to
        `create_match_list`; the CSE API resolves it to the internal column
        ID at list-creation time.

        Columns are org-scoped — registration on one instance does not
        propagate. There is a hard cap of 10 custom columns per org.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        data = await request_json(instance, "GET", "/sec/v1/custom-match-list-columns")
        return format_response(data=data.get("data", data))

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_custom_match_list_column(
        instance: str,
        name: str,
        fields: str,
    ) -> str:
        """[WRITE] Create a custom match list column. Requires confirmation.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Column name. Becomes the `target_column` value passed to
                  `create_match_list`. Must be unique within the org.
            fields: JSON array of underlying record field names. Match lists
                    bound to this column fire when any of the listed fields
                    on a record matches a list value.
                    Example: '["dstDevice_ip_countryName", "srcDevice_ip_countryName"]'

        Cap: 10 custom columns per org.
        """
        logger.info("create_custom_match_list_column: instance=%s, name=%r", instance, name)
        parsed_fields = json.loads(fields)
        resp = await request(
            instance, "POST", "/sec/v1/custom-match-list-columns",
            json={"fields": {"name": name, "fields": parsed_fields}},
        )
        if resp.status_code >= 400:
            body = resp.text
            logger.error("create_custom_match_list_column %r failed (%d): %s", name, resp.status_code, body)
            return format_response(status="error", message=f"HTTP {resp.status_code}: {body}")
        logger.info("Custom column %r created", name)
        return format_response(data=resp.json(), message=f"Custom column '{name}' created.")

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("column_id", "/sec/v1/custom-match-list-columns/{column_id}", label_cse_name)
    @write_tool
    async def update_custom_match_list_column(
        instance: str,
        column_id: str,
        name: str,
        fields: str,
    ) -> str:
        """[WRITE] Update a custom match list column. Requires confirmation.

        The CSE API replaces both `name` and `fields` — there is no partial
        update. Pass the desired final state for both.

        Args:
            instance: Name of the registered Sumo Logic instance.
            column_id: The custom column's ID.
            name: New (or unchanged) column name.
            fields: JSON array of underlying record field names. Replaces the
                    existing field list entirely.
        """
        logger.info("update_custom_match_list_column: instance=%s, id=%s", instance, column_id)
        safe_id(column_id, "column_id")
        parsed_fields = json.loads(fields)
        resp = await request(
            instance, "PUT", f"/sec/v1/custom-match-list-columns/{column_id}",
            json={"fields": {"name": name, "fields": parsed_fields}},
        )
        ensure_success(resp)
        logger.info("Custom column %s updated", column_id)
        return format_response(data=resp.json(), message=f"Custom column {column_id} updated.")

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_custom_match_list_column(
        instance: str,
        column_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a custom match list column. Requires Teams approval.

        Any match list bound to this column will become unbound and inert.
        Migrate list bindings to another column before deletion.

        IMPORTANT: Custom column IDs are NOT portable across instances — the
        same ID may name a different column elsewhere. The column's name is
        resolved on every target before the approval card is sent (so the
        approver sees what the ID names), a fan-out is refused when the ID
        names different columns across targets, and the name is re-verified
        immediately before each delete; a column that vanished while the
        card waited reports a no-op.

        Args:
            instance: Name of the registered Sumo Logic instance.
            column_id: The custom column's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(column_id, "column_id")
        target_names = _resolve_targets(instance, instances)
        fetch_name = label_fetcher(
            f"/sec/v1/custom-match-list-columns/{column_id}", label_cse_name,
        )
        what = f"custom column {column_id}"

        # Identity capture on EVERY target before the card (see
        # delete_match_list).
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=what, must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_name = approved_names[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_name, approved_names[name], what=what,
                tool_name="delete_custom_match_list_column", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/sec/v1/custom-match-list-columns/{column_id}")
            ensure_success(resp)
            logger.info("Custom column %s ('%s') deleted on %s", column_id, expected_name, name)
            return {"status": "success", "name": expected_name}

        return await multi_instance_write(
            tool_name="delete_custom_match_list_column",
            action_summary=f"delete_custom_match_list_column({column_id} '{expected_name}')",
            parameters={
                "column_id": column_id, "name": expected_name,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"column_id": column_id},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("match_list_id", "/sec/v1/match-lists/{match_list_id}", label_cse_name)
    @write_tool
    async def add_match_list_items(
        instance: str,
        match_list_id: str,
        items: str,
    ) -> str:
        """[WRITE] Add items to a match list. Requires confirmation before execution.

        Items are sent in batches of 100 (the CSE API caps items per
        request). Batches are POSTed sequentially; a failing batch is
        reported with the API's reason and does not stop later batches.

        Args:
            instance: Name of the registered Sumo Logic instance.
            match_list_id: The match list's ID.
            items: JSON array of items, each with "value" (required), "active"
                   (required bool), "description" (required), and optional
                   "expiration" (ISO 8601 datetime).
                   Example: '[{"value": "208.73.55.33", "active": true, "description": "Corporate VPN Cedar Rapids"}]'
        """
        logger.info("add_match_list_items: instance=%s, list=%s", instance, match_list_id)
        safe_id(match_list_id, "match_list_id")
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
                    f"/sec/v1/match-lists/{match_list_id}/items",
                    json={"items": batch},
                )
                ensure_success(resp)
                items_added += len(batch)
            except Exception as e:
                logger.error(
                    "add_match_list_items batch %d/%d failed on %s: %s",
                    batch_num, len(batches), instance, e,
                )
                batch_errors.append({
                    "batch": batch_num, "item_count": len(batch), "error": str(e),
                })
        logger.info(
            "Added %d/%d items to match list %s in %d batch(es)",
            items_added, len(parsed_items), match_list_id, len(batches),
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
                    f"{items_added} of {len(parsed_items)} items added to match "
                    f"list {match_list_id}; {len(batch_errors)} of {len(batches)} "
                    f"batch(es) failed."
                ),
            )
        return format_response(
            data=data,
            message=f"{items_added} items added to match list in {len(batches)} batch(es).",
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_match_list_items(
        instance: str,
        list_ids: str = "",
        q: str = "",
        value: str = "",
        max_results: int = 100,
    ) -> str:
        """[READ] List items across match lists with optional filters.

        The q DSL is normalized before sending: field names are canonicalized
        and plain string values are auto-quoted. Unknown field names are
        dropped with a warning.

        Valid q fields: active, created, description, expirationDate, id,
        listName, targetColumn, value.

        Args:
            instance: Name of the registered Sumo Logic instance.
            list_ids: Comma-separated match list IDs to filter by. Optional.
            q: Search DSL query. Examples: 'listName:"corporate_egress_ips"',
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
        path = f"/sec/v1/match-list-items?{params}" if params else "/sec/v1/match-list-items"
        result = await paginate_cse(instance, path, max_items=max_results)
        return store_and_profile(
            result.items, f"match_list_items:{instance}",
            truncated=result.truncated, extra=extra,
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_match_list_item(instance: str, item_id: str) -> str:
        """[READ] Get a match list item by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            item_id: The match list item's ID.
        """
        safe_id(item_id, "item_id")
        data = await request_json(instance, "GET", f"/sec/v1/match-list-items/{item_id}")
        return format_response(data=data.get("data", data))

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("item_id", "/sec/v1/match-list-items/{item_id}", label_match_list_item)
    @write_tool
    async def update_match_list_item(
        instance: str,
        item_id: str,
        active: bool | None = None,
        description: str = "",
        expiration: str = "",
    ) -> str:
        """[WRITE] Update a match list item. Confirm with user before executing.

        Only provided fields are changed.

        Args:
            instance: Name of the registered Sumo Logic instance.
            item_id: The match list item's ID.
            active: Whether the item is active. Leave as None to keep current.
            description: Description for the item. Leave empty to keep current.
            expiration: Optional expiration datetime in ISO 8601 format.
        """
        logger.info("update_match_list_item: instance=%s, item=%s", instance, item_id)
        safe_id(item_id, "item_id")
        fields: dict[str, Any] = {}
        if active is not None:
            fields["active"] = active
        if description:
            fields["description"] = description
        if expiration:
            fields["expiration"] = expiration
        if not fields:
            return format_response(
                status="error",
                message="No changes specified. Provide at least one of: active, description, expiration.",
            )
        resp = await request(
            instance, "PUT", f"/sec/v1/match-list-items/{item_id}",
            json={"fields": fields},
        )
        ensure_success(resp)
        logger.info("Match list item %s updated", item_id)
        return format_response(data=resp.json(), message=f"Match list item {item_id} updated.")

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_match_list_item(
        instance: str,
        item_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete an item from a match list. Requires Teams approval.

        IMPORTANT: Item IDs are NOT portable across instances. The item
        ("value in listName") is resolved on every target before the
        approval card is sent, a fan-out is refused when the ID names
        different items across targets, and the item is re-verified
        immediately before each delete; an item that vanished while the
        card waited reports a no-op.

        Args:
            instance: Name of the registered Sumo Logic instance.
            item_id: The match list item's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(item_id, "item_id")
        target_names = _resolve_targets(instance, instances)
        fetch_item = label_fetcher(f"/sec/v1/match-list-items/{item_id}", label_match_list_item)
        what = f"match list item {item_id}"

        approved_items, ident_error = await capture_identities(
            target_names, fetch_item, what=what, must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_item = approved_items[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_item, approved_items[name], what=what,
                tool_name="delete_match_list_item", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/sec/v1/match-list-items/{item_id}")
            ensure_success(resp)
            logger.info("Match list item %s (%s) deleted on %s", item_id, expected_item, name)
            return {"status": "success", "item": expected_item}

        return await multi_instance_write(
            tool_name="delete_match_list_item",
            action_summary=f"delete_match_list_item({item_id} '{expected_item}')",
            parameters={"item_id": item_id, "item": expected_item, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"item_id": item_id},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def bulk_delete_match_list_items(
        instance: str,
        item_ids: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Bulk delete match list items by ID. Requires Teams approval.

        IMPORTANT: Item IDs are NOT portable across instances. Every item
        ("value in listName") is resolved on every target before the
        approval card is sent — bounded to 300 lookups per card, split
        larger batches — a fan-out is refused when an ID names different
        items across targets, and each item is re-verified immediately
        before the delete; items that vanished while the card waited are
        skipped, and a changed item aborts that target with nothing deleted.

        Args:
            instance: Name of the registered Sumo Logic instance.
            item_ids: Comma-separated list of match list item IDs to delete.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        ids = parse_id_list(item_ids, param="item_ids", example="<item-id>,<item-id>")
        if not ids:
            return format_response(
                status="error",
                message="item_ids is empty — nothing to delete, so no approval card was sent.",
            )
        for item_id in ids:
            safe_id(item_id, "item_ids")
        target_names = _resolve_targets(instance, instances)
        if len(ids) * len(target_names) > MAX_IDENTITY_LOOKUPS:
            return format_response(
                status="error",
                message=(
                    f"{len(ids)} item id(s) x {len(target_names)} instance(s) "
                    f"exceeds the {MAX_IDENTITY_LOOKUPS}-lookup cap for one "
                    f"approval card — split the batch so each card stays "
                    f"reviewable."
                ),
            )

        fetchers = {
            item_id: label_fetcher(f"/sec/v1/match-list-items/{item_id}", label_match_list_item)
            for item_id in ids
        }
        approved: dict[str, dict[str, str]] = {}  # item_id -> {target: label}
        for item_id in ids:
            labels, ident_error = await capture_identities(
                target_names, fetchers[item_id], what=f"match list item {item_id}",
                must_agree=True,
            )
            if ident_error:
                return format_response(status="error", message=ident_error)
            approved[item_id] = labels
        items_preview = {item_id: approved[item_id][target_names[0]] for item_id in ids}

        async def _apply_one(name: str) -> dict[str, Any]:
            present: list[str] = []
            skipped: list[str] = []
            for item_id in ids:
                noop = await verify_identity(
                    name, fetchers[item_id], approved[item_id][name],
                    what=f"match list item {item_id}",
                    tool_name="bulk_delete_match_list_items", vanished_is_noop=True,
                )
                if noop is not None:
                    skipped.append(item_id)
                else:
                    present.append(item_id)
            if not present:
                return {"status": "success", "deleted": 0, "skipped_absent": skipped}
            resp = await request(
                name, "POST", "/sec/v1/match-list-items/bulk-delete",
                json={"ids": present},
            )
            ensure_success(resp)
            logger.info("Bulk deleted %d match list items on %s", len(present), name)
            result: dict[str, Any] = {"status": "success", "deleted": len(present)}
            if skipped:
                result["skipped_absent"] = skipped
            return result

        return await multi_instance_write(
            tool_name="bulk_delete_match_list_items",
            action_summary=f"bulk_delete_match_list_items({len(ids)} ids)",
            parameters={"item_ids": ids, "items": items_preview, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"item_ids": ids},
        )