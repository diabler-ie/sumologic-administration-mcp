"""Field Extraction Rule (FER) management tools.

FERs parse and enrich log data at ingest time. They are commonly used
to assign CSE parsers, set _siemforward, and extract key fields.
"""

from __future__ import annotations

import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import request, request_json, ensure_success, paginate_token
from ..cache import store_and_profile
from ..util import format_response, parse_bool_arg, safe_id, tool_safe, write_tool
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, identity_drift_error, label_fetcher, verify_identity,
)
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_fers(
        instance: str,
        max_results: int = 200,
    ) -> str:
        """[READ] List Field Extraction Rules (FERs).

        FERs parse and enrich logs at ingest time. They are commonly used
        to assign CSE parsers via the _parser field, set _siemforward,
        and extract key fields.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max FERs to return. Default 200.
        """
        logger.info("list_fers: instance=%s", instance)
        result = await paginate_token(
            instance, "/v1/extractionRules",
            items_key="data", page_size=100, max_items=max_results,
        )
        fers = result.items

        enabled = sum(1 for f in fers if f.get("enabled", False))
        logger.info("list_fers: %d total (%d enabled)", len(fers), enabled)
        return store_and_profile(
            fers, f"fers:{instance}", truncated=result.truncated,
            extra={"summary": {
                "total": len(fers),
                "enabled": enabled,
                "disabled": len(fers) - enabled,
            }},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_fer(instance: str, fer_id: str) -> str:
        """[READ] Get a specific Field Extraction Rule by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            fer_id: The FER's ID (e.g. "0000000000023409").
        """
        safe_id(fer_id, "fer_id")
        data = await request_json(instance, "GET", f"/v1/extractionRules/{fer_id}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_fer(
        instance: str,
        name: str,
        scope: str,
        parse_expression: str,
        enabled: bool = True,
    ) -> str:
        """[WRITE] Create a Field Extraction Rule (FER).

        FERs run at ingest time and apply to all logs matching the scope.
        Common uses:
        - Assign a CSE parser: set _parser to a system parser path
        - Enable SIEM forwarding: set _siemforward to "true"
        - Set vendor/product metadata: _siemvendor, _siemproduct
        - Extract fields from raw logs for indexing

        Parser path convention: /Parsers/System/<Vendor>/<Parser Name>

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Descriptive name for the FER (e.g. "CSE - Check Point Firewall").
            scope: Source scope expression (e.g. '_sourceCategory=/prod/checkpoint').
            parse_expression: The parse expression to apply. Use Sumo query syntax.
                Example: '"true" as _siemforward | "/Parsers/System/Check Point/Check Point Firewall" as _parser'
            enabled: Whether the FER is active. Default true.
        """
        logger.info("create_fer: instance=%s, name=%r, scope=%r", instance, name, scope)
        body = {
            "name": name,
            "scope": scope,
            "parseExpression": parse_expression,
            "enabled": enabled,
        }
        resp = await request(
            instance, "POST", "/v1/extractionRules",
            json=body,
        )
        ensure_success(resp)
        data = resp.json()
        fer_id = data.get("id", "unknown")
        logger.info("FER %r created (id=%s) on %s", name, fer_id, instance)
        return format_response(
            data=data,
            message=f"FER '{name}' created (id={fer_id}). Scope: {scope}",
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_fer(
        instance: str,
        fer_id: str,
        name: str = "",
        scope: str = "",
        parse_expression: str = "",
        enabled: str = "",
        instances: str = "",
    ) -> str:
        """[WRITE] Update an existing Field Extraction Rule. Requires Teams approval.

        Only provided fields are changed. Fetches the current FER on each
        target instance first and merges your changes.

        Args:
            instance: Name of the registered Sumo Logic instance.
            fer_id: The FER's ID.
            name: New name. Leave empty to keep current.
            scope: New scope expression. Leave empty to keep current.
            parse_expression: New parse expression. Leave empty to keep current.
            enabled: "true" or "false" to change. Leave empty to keep current.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(fer_id, "fer_id")
        try:
            enabled_arg = parse_bool_arg(enabled, "enabled")
        except ValueError as e:
            return format_response(status="error", message=str(e))
        changes: dict[str, Any] = {
            k: v for k, v in (
                ("name", name), ("scope", scope), ("parse_expression", parse_expression),
            ) if v
        }
        if enabled_arg is not None:
            changes["enabled"] = enabled_arg
        if not changes:
            return format_response(
                status="error",
                message="No changes specified. Provide at least one of: name, scope, parse_expression, enabled.",
            )
        target_names = _resolve_targets(instance, instances)

        # FER IDs are per-instance: name every target's FER on the card and
        # re-check before mutating (TOCTOU rule).
        fetch_name = label_fetcher(f"/v1/extractionRules/{fer_id}", lambda d: d.get("name", ""))
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=f"FER {fer_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name_: str) -> dict[str, Any]:
            current = await request_json(name_, "GET", f"/v1/extractionRules/{fer_id}")
            if current.get("name", "") != approved_names[name_]:
                raise identity_drift_error(
                    name_, f"FER {fer_id}", current.get("name", ""),
                    approved_names[name_], "update_fer",
                )
            body: dict[str, Any] = {
                "name": name or current["name"],
                "scope": scope or current["scope"],
                "parseExpression": parse_expression or current["parseExpression"],
                "enabled": current["enabled"] if enabled_arg is None else enabled_arg,
            }
            resp = await request(name_, "PUT", f"/v1/extractionRules/{fer_id}", json=body)
            ensure_success(resp)
            logger.info("FER %s updated on %s", fer_id, name_)
            return resp.json()

        return await multi_instance_write(
            tool_name="update_fer",
            action_summary=f"update_fer({fer_id}) changing {sorted(changes)}",
            parameters={
                "fer_id": fer_id, "fer_names": approved_names,
                "changes": changes, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"fer_id": fer_id, "fer_names": approved_names, "changes": changes},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_fer(
        instance: str,
        fer_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a Field Extraction Rule. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            fer_id: The FER's ID to delete.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(fer_id, "fer_id")
        target_names = _resolve_targets(instance, instances)

        fetch_name = label_fetcher(f"/v1/extractionRules/{fer_id}", lambda d: d.get("name", ""))
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=f"FER {fer_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_name, approved_names[name],
                what=f"FER {fer_id}", tool_name="delete_fer", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/v1/extractionRules/{fer_id}")
            ensure_success(resp)
            logger.info("FER %s (%s) deleted on %s", fer_id, approved_names[name], name)
            return {"status": "success", "fer_name": approved_names[name]}

        return await multi_instance_write(
            tool_name="delete_fer",
            action_summary=f"delete_fer({fer_id})",
            parameters={"fer_id": fer_id, "fer_names": approved_names, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"fer_id": fer_id, "fer_names": approved_names},
        )

