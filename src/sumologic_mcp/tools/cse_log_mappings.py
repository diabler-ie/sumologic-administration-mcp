"""CSE Log Mapping tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_cse
from ..cache import store_and_profile
from ..util import format_response, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_mapping
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, label_fetcher, verify_identity,
)
from ..approval import confirm_with_user
from .cse_common import _API_SAFE_Q_FIELDS_LOG_MAPPINGS, _build_query_string, _normalize_q_filter

logger = logging.getLogger(__name__)


# Note (2026-06-23): an earlier _strip_nulls() helper was removed from this
# module. The Sumo CSE API was thought to reject null-valued keys in PUT field
# entries, but empirical testing showed PUT
# accepts the nulls fine — the 400s that motivated _strip_nulls were actually
# caused by `enabled` being included in the update body (see
# update_log_mapping below).


def _mapping_label_fetcher(log_mapping_id: str):
    """Label a mapping as ``name [source]`` — the source (jask vs user)
    disambiguates built-in mappings from custom overrides of the same name."""

    def _extract(payload: dict[str, Any]) -> str:
        d = payload.get("data", payload)
        return f"{d.get('name', '')} [{d.get('source', '?')}]"

    return label_fetcher(f"/sec/v1/log-mappings/{log_mapping_id}", _extract)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_log_mappings(
        instance: str,
        q: str = "",
        max_results: int = 10000,
    ) -> str:
        """[READ] List CSE log mappings.

        Log mappings define how parsed log fields are mapped into CSE's
        normalized record schema. Each mapping matches a vendor/product/eventId
        combination and produces a specific record type.

        IMPORTANT: Custom mapping IDs (source: "user") differ across instances.
        Built-in mapping IDs (source: "jask") are consistent. For multi-instance
        operations on custom mappings, look up by name, not ID.

        The q DSL is normalized before sending: field names are canonicalized
        and plain string values are auto-quoted so hyphenated values work.
        Unknown field names are dropped with a warning.

        Valid fields: created, createdBy, enabled, eventIdPattern, id,
        isCustom, isStructured, lastUpdated, lastUpdatedBy, logFormat, name,
        parentId, patternName, product, recordCount07D, recordCount24H,
        recordType, source, vendor.

        Args:
            instance: Name of the registered Sumo Logic instance.
            q: Search DSL query. Examples: 'source:"user"',
                'vendor:"Microsoft" product:"Defender Advanced Hunting"',
                'recordCount24H:>1000', 'isCustom:true'. Optional.
            max_results: Max mappings to return. Default 10000.
        """
        api_q, extra, error = _normalize_q_filter(q, _API_SAFE_Q_FIELDS_LOG_MAPPINGS)
        if error:
            return format_response(status="error", message=error)
        params = _build_query_string({"q": api_q})
        path = f"/sec/v1/log-mappings?{params}" if params else "/sec/v1/log-mappings"
        result = await paginate_cse(instance, path, max_items=max_results)
        return store_and_profile(
            result.items, f"log_mappings:{instance}",
            truncated=result.truncated, extra=extra,
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_log_mapping(instance: str, log_mapping_id: str) -> str:
        """[READ] Get a log mapping by ID.

        The returned `source` field indicates whether the mapping is built-in
        (`"jask"`) or custom (`"user"`). To modify a built-in mapping, do NOT
        use update_log_mapping directly — Sumo may overwrite changes on
        platform updates. Use the override pattern instead: create_log_mapping
        for a custom version, then toggle_log_mapping_enabled to disable the
        built-in. See sumo://reference/api-gotchas "Log Mapping API" section.

        Args:
            instance: Name of the registered Sumo Logic instance.
            log_mapping_id: The log mapping's ID.
        """
        safe_id(log_mapping_id, "log_mapping_id")
        data = await request_json(instance, "GET", f"/sec/v1/log-mappings/{log_mapping_id}")
        return format_response(data=data.get("data", data))

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_log_mapping_vendors_and_products(
        instance: str,
        vendor: str = "",
        product: str = "",
    ) -> str:
        """[READ] List the CSE vendor/product catalog used by log mappings.

        Each entry is {guid, vendor, product}. Use it to look up the
        product_guid that create_log_mapping requires — including for
        products that have no existing mapping to copy the GUID from.

        Args:
            instance: Name of the registered Sumo Logic instance.
            vendor: Optional server-side filter on vendor name.
            product: Optional server-side filter on product name.
        """
        params = _build_query_string({"vendor": vendor, "product": product})
        path = (
            f"/sec/v1/vendors-and-products?{params}"
            if params else "/sec/v1/vendors-and-products"
        )
        data = await request_json(instance, "GET", path)
        items = data.get("data") or []
        return store_and_profile(items, f"vendors_products:{instance}")

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("parent_id", "/sec/v1/log-mappings/{parent_id}", label_mapping)
    @write_tool
    async def create_log_mapping(
        instance: str,
        name: str,
        record_type: str,
        product_guid: str,
        enabled: bool,
        vendor: str,
        product: str,
        event_id_pattern: str,
        log_format: str = "JSON",
        fields: str = "[]",
        skipped_values: str = '[]',
        relates_entities: bool = False,
        parent_id: str = "",
    ) -> str:
        """[WRITE] Create a CSE log mapping. Requires confirmation before execution.

        A log mapping tells CSE how to normalize parsed log data into CSE record
        fields. It matches on vendor + product + eventIdPattern and produces a
        specific record type.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Display name for the mapping.
            record_type: CSE record type — one of "Audit", "AuditChange",
                         "AuditFile", "AuditResourceAccess", "Authentication",
                         "Email", "Endpoint", "Network", "NetworkDHCP",
                         "NetworkDNS", "NetworkHTTP", "NetworkProxy", "Notification".
            product_guid: Product GUID identifying the vendor/product combo.
                          Look it up with list_log_mapping_vendors_and_products,
                          or copy it from an existing mapping for the same product.
            enabled: Whether the mapping is active.
            vendor: Vendor name as set by the parser (e.g. "Microsoft").
            product: Product name as set by the parser (e.g. "Defender Advanced Hunting").
            event_id_pattern: Regex pattern matching event IDs this mapping handles
                              (e.g. "AdvancedHunting-(DeviceEvents|DeviceInfo)").
            log_format: Log format — typically "JSON". Default "JSON".
            fields: JSON array of field mappings. Each object must have "name"
                    (the CSE normalized field) and "value" (the source field path).
                    Optional keys: "valueType" (constant|lookup|taggedField|
                    templateValue), "skippedValues", "lookup" (object with
                    "key"/"value" for lookups), "defaultValue", "format",
                    "alternateValues", "splitDelimiter", "splitIndex",
                    "fieldJoin", "joinDelimiter", "formatParameters".
                    Example: '[{"name": "device_hostname", "value": "properties.DeviceName"}]'
            skipped_values: JSON array of values to skip during mapping
                            (e.g. '[",", "-", "null"]'). Default empty.
            relates_entities: Whether this mapping relates entities. Default False.
            parent_id: Optional parent folder ID for organizing mappings.
        """
        logger.info("create_log_mapping: instance=%s, name=%r", instance, name)
        try:
            parsed_fields = json.loads(fields.strip() or "[]")
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in fields: {e}")
        try:
            parsed_skipped = json.loads(skipped_values.strip() or "[]")
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in skipped_values: {e}")

        body: dict[str, Any] = {
            "name": name,
            "recordType": record_type,
            "productGuid": product_guid,
            "enabled": enabled,
            "relatesEntities": relates_entities,
            "fields": parsed_fields,
            "skippedValues": parsed_skipped,
            "structuredInputs": [{
                "logFormat": log_format,
                "vendor": vendor,
                "product": product,
                "eventIdPattern": event_id_pattern,
            }],
        }
        if parent_id:
            body["parentId"] = parent_id

        resp = await request(
            instance, "POST", "/sec/v1/log-mappings",
            json={"fields": body},
        )
        if resp.status_code >= 400:
            error_detail = resp.text
            logger.error("create_log_mapping HTTP %s: %s", resp.status_code, error_detail)
            return format_response(status="error", message=f"HTTP {resp.status_code}: {error_detail}")
        logger.info("Log mapping %r created", name)
        return format_response(data=resp.json(), message=f"Log mapping '{name}' created.")

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_log_mapping(
        instance: str,
        log_mapping_id: str,
        name: str,
        record_type: str,
        product_guid: str,
        vendor: str,
        product: str,
        event_id_pattern: str,
        log_format: str = "JSON",
        fields: str = "[]",
        skipped_values: str = '[]',
        enabled: bool | None = None,
        relates_entities: bool = False,
        parent_id: str = "",
        instances: str = "",
    ) -> str:
        """[WRITE] Update a CSE log mapping. Requires Teams approval.

        WARNING: Do NOT use this on built-in mappings (source: "jask"). The
        API accepts the update, but Sumo may overwrite your changes on
        platform/CSE content updates, silently reverting the fix. Instead use
        the override pattern: create_log_mapping for a custom version
        mirroring the built-in (same vendor/product/eventIdPattern/recordType/
        productGuid) with your changes, then toggle_log_mapping_enabled to
        disable the built-in. See sumo://reference/api-gotchas "Log Mapping
        API" section.

        Args:
            instance: Name of the registered Sumo Logic instance.
            log_mapping_id: The log mapping's ID.
            name: Display name for the mapping.
            record_type: CSE record type (e.g. "Audit", "Authentication", "Network").
            product_guid: Product GUID identifying the vendor/product combo.
            vendor: Vendor name as set by the parser.
            product: Product name as set by the parser.
            event_id_pattern: Regex pattern matching event IDs this mapping handles.
            log_format: Log format — typically "JSON". Default "JSON".
            fields: JSON array of field mappings (same format as create).
            skipped_values: JSON array of values to skip during mapping. Default empty.
            enabled: True/False to change the mapping's enabled state. Omit
                     to leave it as it is — the old default of True silently
                     re-enabled deliberately disabled mappings on every edit.
            relates_entities: Whether this mapping relates entities. Default False.
            parent_id: Optional parent folder ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(log_mapping_id, "log_mapping_id")
        try:
            parsed_fields = json.loads(fields.strip() or "[]")
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in fields: {e}")
        try:
            parsed_skipped = json.loads(skipped_values.strip() or "[]")
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in skipped_values: {e}")

        # NB: `enabled` is intentionally omitted from this body. The
        # /sec/v1/log-mappings/{id} PUT schema does NOT include `enabled`
        # in its allowed properties, and sending it triggers a useless 400
        # ("Invalid values provided for parameter \"fields\": "). The enabled
        # state is synced via a follow-up PUT to .../enabled below.
        body: dict[str, Any] = {
            "name": name,
            "recordType": record_type,
            "productGuid": product_guid,
            "relatesEntities": relates_entities,
            "fields": parsed_fields,
            "skippedValues": parsed_skipped,
            "structuredInputs": [{
                "logFormat": log_format,
                "vendor": vendor,
                "product": product,
                "eventIdPattern": event_id_pattern,
            }],
        }
        if parent_id:
            body["parentId"] = parent_id

        target_names = _resolve_targets(instance, instances)

        # Custom mapping IDs differ per instance (see list_log_mappings): name
        # every target's mapping on the card and re-check before writing.
        fetch_label = _mapping_label_fetcher(log_mapping_id)
        approved_labels, ident_error = await capture_identities(
            target_names, fetch_label, what=f"log mapping {log_mapping_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name_: str) -> dict[str, Any]:
            await verify_identity(
                name_, fetch_label, approved_labels[name_],
                what=f"log mapping {log_mapping_id}", tool_name="update_log_mapping",
            )
            resp = await request(
                name_, "PUT", f"/sec/v1/log-mappings/{log_mapping_id}",
                json={"fields": body},
            )
            ensure_success(resp)
            if enabled is None:
                logger.info("Log mapping %s updated on %s (enabled untouched)", log_mapping_id, name_)
                return resp.json()
            # The definition PUT already applied; the enabled flag lives on a
            # separate endpoint. Say so if this second step fails.
            enabled_resp = await request(
                name_, "PUT", f"/sec/v1/log-mappings/{log_mapping_id}/enabled",
                json={"enabled": enabled},
            )
            if enabled_resp.status_code >= 400:
                raise RuntimeError(
                    f"definition update APPLIED, but the follow-up enabled={enabled} "
                    f"sync failed: HTTP {enabled_resp.status_code} on /enabled: "
                    f"{enabled_resp.text[:300]}"
                )
            logger.info("Log mapping %s updated on %s (enabled=%s)", log_mapping_id, name_, enabled)
            return enabled_resp.json()

        return await multi_instance_write(
            tool_name="update_log_mapping",
            action_summary=f"update_log_mapping({log_mapping_id}, name={name!r})",
            parameters={
                "log_mapping_id": log_mapping_id, "mapping_labels": approved_labels,
                # The PUT REPLACES the definition — the approver must see all of
                # it (record type, GUID, vendor/product, pattern, fields ...),
                # not just the name (2026-09-03 external review).
                "changes": body, "enabled": enabled, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"log_mapping_id": log_mapping_id, "name": name},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def toggle_log_mapping_enabled(
        instance: str,
        log_mapping_id: str,
        enabled: bool,
        instances: str = "",
    ) -> str:
        """[WRITE] Enable or disable a CSE log mapping. Requires Teams approval.

        Uses the dedicated /log-mappings/{id}/enabled endpoint which only
        requires the enabled flag — no need to provide the full mapping definition.

        Common use: as the second half of the built-in override pattern —
        after creating a custom mapping (source: "user") with the same
        eventIdPattern, disable the built-in (source: "jask") so the custom
        one is the sole matching enabled mapping. See
        sumo://reference/api-gotchas "Log Mapping API" section.

        Args:
            instance: Name of the registered Sumo Logic instance.
            log_mapping_id: The log mapping's ID.
            enabled: Whether the mapping should be active.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(log_mapping_id, "log_mapping_id")
        target_names = _resolve_targets(instance, instances)
        state = "enabled" if enabled else "disabled"

        fetch_label = _mapping_label_fetcher(log_mapping_id)
        approved_labels, ident_error = await capture_identities(
            target_names, fetch_label, what=f"log mapping {log_mapping_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(
                name, fetch_label, approved_labels[name],
                what=f"log mapping {log_mapping_id}", tool_name="toggle_log_mapping_enabled",
            )
            resp = await request(
                name, "PUT", f"/sec/v1/log-mappings/{log_mapping_id}/enabled",
                json={"enabled": enabled},
            )
            ensure_success(resp)
            logger.info("Log mapping %s (%s) %s on %s", log_mapping_id, approved_labels[name], state, name)
            return resp.json()

        return await multi_instance_write(
            tool_name="toggle_log_mapping_enabled",
            action_summary=f"toggle_log_mapping_enabled({log_mapping_id}, enabled={enabled})",
            parameters={
                "log_mapping_id": log_mapping_id, "mapping_labels": approved_labels,
                "enabled": enabled, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"log_mapping_id": log_mapping_id, "enabled": enabled},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_log_mapping(
        instance: str,
        log_mapping_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a CSE log mapping. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            log_mapping_id: The log mapping's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(log_mapping_id, "log_mapping_id")
        target_names = _resolve_targets(instance, instances)

        fetch_label = _mapping_label_fetcher(log_mapping_id)
        approved_labels, ident_error = await capture_identities(
            target_names, fetch_label, what=f"log mapping {log_mapping_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_label, approved_labels[name],
                what=f"log mapping {log_mapping_id}", tool_name="delete_log_mapping",
                vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/sec/v1/log-mappings/{log_mapping_id}")
            ensure_success(resp)
            logger.info("Log mapping %s (%s) deleted on %s", log_mapping_id, approved_labels[name], name)
            return {"status": "success", "mapping": approved_labels[name]}

        return await multi_instance_write(
            tool_name="delete_log_mapping",
            action_summary=f"delete_log_mapping({log_mapping_id})",
            parameters={
                "log_mapping_id": log_mapping_id, "mapping_labels": approved_labels,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"log_mapping_id": log_mapping_id},
        )