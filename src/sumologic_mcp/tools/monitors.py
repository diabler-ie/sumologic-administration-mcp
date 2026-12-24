"""Monitor and alert management tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import PaginatedResult, ensure_success, request, request_json
from ..cache import store_and_profile
from ..util import format_response, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_name
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, label_fetcher, verify_identity,
)
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)

# Monitor states that count as "triggered" (firing)
_TRIGGERED_STATES = ("Critical", "Warning", "MissingData")


def _is_triggered(status: Any) -> bool:
    """True when a monitor's status carries a triggered state.

    Folder children from the tree walk carry ``status`` as a list of strings
    (e.g. ``["Critical"]``); some responses nest it as ``{"status": "..."}``.
    Handle both shapes.
    """
    if isinstance(status, list):
        return any(s in _TRIGGERED_STATES for s in status)
    if isinstance(status, dict):
        return status.get("status", "") in _TRIGGERED_STATES
    return status in _TRIGGERED_STATES


_DEPTH_WARNING = "Monitor folder depth limit reached. Counts cover visited folders only."


async def _walk_monitor_tree(
    instance_name: str, node_id: str = "root", max_depth: int = 10,
) -> PaginatedResult:
    """Report an unexplored subtree even if no monitors were found elsewhere."""
    if max_depth <= 0:
        return PaginatedResult([], truncated=True, warning=_DEPTH_WARNING)

    data = await request_json(instance_name, "GET", f"/v1/monitors/{node_id}")
    children = data.get("children")
    if not isinstance(children, list):
        raise ValueError("Invalid monitor folder response: expected a children array.")

    monitors: list[dict[str, Any]] = []
    incomplete = False
    for child in children:
        if child.get("contentType") == "Monitor":
            monitors.append(child)
        elif child.get("contentType") == "Folder":
            sub_monitors = await _walk_monitor_tree(
                instance_name, child["id"], max_depth - 1
            )
            monitors.extend(sub_monitors.items)
            incomplete |= sub_monitors.truncated
    return PaginatedResult(monitors, incomplete, _DEPTH_WARNING if incomplete else None)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_monitors(
        instance: str,
        max_results: int = 500,
    ) -> str:
        """[READ] List all monitors by walking the monitors library tree.

        Returns all monitors with their status, trigger conditions, and queries.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max monitors to return. Default 500.
        """
        result = await _walk_monitor_tree(instance)
        capped = len(result.items) > max_results
        return store_and_profile(
            result.items[:max_results], f"monitors:{instance}",
            truncated=capped or result.truncated,
            truncation_warning=result.warning if not capped else None,
            extra={"warning": result.warning} if capped and result.warning else None,
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_monitor(instance: str, monitor_id: str) -> str:
        """[READ] Get detailed info for a specific monitor.

        Args:
            instance: Name of the registered Sumo Logic instance.
            monitor_id: The monitor's ID.
        """
        safe_id(monitor_id, "monitor_id")
        data = await request_json(instance, "GET", f"/v1/monitors/{monitor_id}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_triggered_monitors(instance: str) -> str:
        """[READ] Get all currently triggered (firing) monitors.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        # Walk tree and filter to triggered
        result = await _walk_monitor_tree(instance)
        triggered = [m for m in result.items if _is_triggered(m.get("status"))]
        data: dict[str, Any] = {"triggered_count": len(triggered), "monitors": triggered}
        if result.truncated:
            data.update(truncated=True, warning=result.warning)
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("parent_id", "/v1/monitors/{parent_id}", label_name, skip_values=("root",))
    @write_tool
    async def create_monitor(
        instance: str,
        name: str,
        monitor_type: str,
        query: str,
        trigger_conditions: str,
        parent_id: str = "root",
        description: str = "",
        notifications: str = "[]",
    ) -> str:
        """[WRITE] Create a new monitor. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the monitor.
            monitor_type: Type — "Logs" or "Metrics".
            query: The search query for the monitor.
            trigger_conditions: JSON array of TriggerCondition objects.  Sumo
                requires a `detectionMethod` discriminator field on each
                condition; valid values include LogsStaticCondition,
                MetricsStaticCondition, LogsOutlierCondition,
                MetricsOutlierCondition, LogsMissingDataCondition,
                MetricsMissingDataCondition, SloSliCondition,
                SloBurnRateCondition, LogsAnomalyCondition, MetricsAnomalyCondition.
                For a logs static threshold, each condition object needs:
                  - "detectionMethod": "LogsStaticCondition"
                  - "triggerType": Critical|Warning|MissingData|ResolvedCritical|ResolvedWarning|ResolvedMissingData
                  - "timeRange": "-5m"|"-10m"|"-15m"|"-30m"|"-1h"|"-3h"|"-6h"|"-12h"|"-24h"
                  - "threshold": number
                  - "thresholdType": GreaterThan|GreaterThanOrEqual|LessThan|LessThanOrEqual
                Pair Critical with ResolvedCritical so Sumo knows when to
                clear the alert. Example for "alert when ResultCount > 0 in
                last 15 min":
                '[{"detectionMethod": "LogsStaticCondition",
                   "triggerType": "Critical", "timeRange": "-15m",
                   "threshold": 0, "thresholdType": "GreaterThan"},
                  {"detectionMethod": "LogsStaticCondition",
                   "triggerType": "ResolvedCritical", "timeRange": "-15m",
                   "threshold": 0, "thresholdType": "LessThanOrEqual"}]'
            parent_id: Folder ID to create in. Default "root".
            description: Optional description.
            notifications: JSON array of MonitorNotification objects.  Each
                has a nested `notification` object (with `connectionType`:
                Email|Webhook|Slack|... and connection-specific fields) and
                `runForTriggerTypes` (array of trigger types to notify on).
                Email example:
                '[{"notification": {"connectionType": "Email",
                                     "recipients": ["alerts@example.com"],
                                     "subject": "Monitor Alert: {{TriggerType}} on {{Name}}",
                                     "messageBody": "See {{QueryUrl}}",
                                     "timeZone": "UTC"},
                   "runForTriggerTypes": ["Critical", "ResolvedCritical"]}]'
                Default "[]".
        """
        logger.info("create_monitor: instance=%s, name=%r, type=%s", instance, name, monitor_type)
        if parent_id == "root":
            root_data = await request_json(instance, "GET", "/v1/monitors/root")
            parent_id = root_data["id"]

        body = {
            "name": name,
            "description": description,
            "type": "MonitorsLibraryMonitor",
            "monitorType": monitor_type,
            "queries": [{"rowId": "A", "query": query}],
            "triggers": json.loads(trigger_conditions),
            "notifications": json.loads(notifications),
        }
        data = await request_json(
            instance, "POST", "/v1/monitors",
            params={"parentId": parent_id},
            json=body,
        )
        logger.info("Monitor %r created: id=%s", name, data.get("id", "unknown"))
        return format_response(
            data=data,
            message=f"Monitor '{name}' created successfully.",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("monitor_id", "/v1/monitors/{monitor_id}", label_name)
    @write_tool
    async def update_monitor(
        instance: str,
        monitor_id: str,
        updates: str,
    ) -> str:
        """[WRITE] Update an existing monitor. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            monitor_id: The monitor's ID.
            updates: JSON string of fields to update. Key fields: "name",
                "description", "isDisabled", "triggers" (array of trigger
                condition objects), "notifications", "queries" (array of
                {"rowId", "query"}), "playbook", "groupNotifications".
                Example: '{"isDisabled": true}' or '{"name": "new name"}'.
        """
        logger.info("update_monitor: instance=%s, monitor_id=%s", instance, monitor_id)
        safe_id(monitor_id, "monitor_id")
        current = await request_json(instance, "GET", f"/v1/monitors/{monitor_id}")
        current.update(json.loads(updates))
        # PUT expects *Update type, not the *Response type from GET
        resp_type = current.get("type", "")
        if resp_type.endswith("Response"):
            current["type"] = resp_type.replace("Response", "Update")
        # Strip read-only fields that the update schema doesn't accept
        for key in ("id", "createdAt", "createdBy", "modifiedAt", "modifiedBy",
                    "contentType", "isSystem", "isMutable",
                    "status", "warnings"):
            current.pop(key, None)
        data = await request_json(
            instance, "PUT", f"/v1/monitors/{monitor_id}", json=current
        )
        logger.info("Monitor %s updated", monitor_id)
        return format_response(data=data, message="Monitor updated successfully.")

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_monitor(
        instance: str,
        monitor_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a monitor. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            monitor_id: The monitor's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(monitor_id, "monitor_id")
        target_names = _resolve_targets(instance, instances)

        # Monitor IDs are per-instance content IDs: name each target's
        # monitor on the card and re-check before deleting (TOCTOU rule).
        fetch_name = label_fetcher(f"/v1/monitors/{monitor_id}", lambda d: d.get("name", ""))
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=f"monitor {monitor_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_name, approved_names[name],
                what=f"monitor {monitor_id}", tool_name="delete_monitor", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/v1/monitors/{monitor_id}")
            ensure_success(resp)
            logger.info("Monitor %s (%s) deleted on %s", monitor_id, approved_names[name], name)
            return {"status": "success", "monitor_name": approved_names[name]}

        return await multi_instance_write(
            tool_name="delete_monitor",
            action_summary=f"delete_monitor({monitor_id})",
            parameters={"monitor_id": monitor_id, "monitor_names": approved_names, "instances": target_names},
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"monitor_id": monitor_id},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def mute_monitor(
        instance: str,
        monitor_id: str,
        mute: bool = True,
        instances: str = "",
    ) -> str:
        """[WRITE] Mute or unmute a monitor. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            monitor_id: The monitor's ID.
            mute: True to mute, False to unmute. Default True.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(monitor_id, "monitor_id")
        target_names = _resolve_targets(instance, instances)
        action = "mute" if mute else "unmute"

        fetch_name = label_fetcher(f"/v1/monitors/{monitor_id}", lambda d: d.get("name", ""))
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=f"monitor {monitor_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(
                name, fetch_name, approved_names[name],
                what=f"monitor {monitor_id}", tool_name="mute_monitor",
            )
            resp = await request(name, "PUT", f"/v1/monitors/{monitor_id}/{action}")
            ensure_success(resp)
            logger.info("Monitor %s (%s) %sd on %s", monitor_id, approved_names[name], action, name)
            return {"status": "success", "monitor_name": approved_names[name]}

        return await multi_instance_write(
            tool_name="mute_monitor",
            action_summary=f"{action}_monitor({monitor_id})",
            parameters={
                "monitor_id": monitor_id, "monitor_names": approved_names,
                "mute": mute, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"monitor_id": monitor_id, "mute": mute},
        )
