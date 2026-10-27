"""Organization management tools (parent-only)."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import request_json
from ..cache import store_and_profile
from ..config import registry
from ..multi import multi_instance
from ..util import format_response, tool_safe

logger = logging.getLogger(__name__)


def _require_parent(instance: str) -> str | None:
    """Validate that the given instance is a parent org.

    Returns None if valid, or an error response string if not.
    """
    inst = registry.get(instance)
    if inst.instance_type != "parent":
        return format_response(
            status="error",
            message=(
                f"Instance '{instance}' is registered as type '{inst.instance_type}'. "
                f"This tool requires a parent instance. "
                f"Re-register with instance_type='parent' if this is your parent org."
            ),
        )
    return None


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_account_info(instance: str) -> str:
        """[READ] Get account information including the org ID.

        Returns the org ID (needed for content permission sharing),
        plan type, and credit entitlements.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        contract = await request_json(
            instance, "GET", "/v1/account/contract",
        )
        org_id = contract.get("orgId", "")
        plan_type = contract.get("planType", "")

        entitlements = {}
        for e in contract.get("entitlements", []):
            label = e.get("label", e.get("entitlementType", "unknown"))
            cap = e.get("capacity") or {}
            entitlements[label] = {
                "value": cap.get("value"),
                "unit": cap.get("unit"),
            }

        return format_response(
            data={
                "org_id": org_id,
                "plan_type": plan_type,
                "entitlements": entitlements,
            },
        )

    @mcp.tool()
    @tool_safe
    async def list_child_orgs(
        instance: str,
        start_date: str = "",
        end_date: str = "",
    ) -> str:
        """[READ] List child organizations and their credit usage.

        Parent-only tool. Returns org inventory with status, allocated
        credits, and usage summary per child org.

        Args:
            instance: Name of the registered parent Sumo Logic instance.
            start_date: Optional start date (YYYY-MM-DD) for usage window.
            end_date: Optional end date (YYYY-MM-DD) for usage window.
        """
        error = _require_parent(instance)
        if error:
            return error

        body: dict[str, Any] = {}
        if start_date:
            body["startDate"] = start_date
        if end_date:
            body["endDate"] = end_date

        data = await request_json(
            instance, "POST", "/v1/organizations/usages", json=body
        )

        children = data.get("data", [])
        active = sum(1 for c in children if c.get("status") == "Active")
        total_allocated = sum(
            c.get("allocatedCredits") or 0 for c in children
        )
        total_used = sum(
            (c.get("usages") or {}).get("totalCreditsUsed") or 0
            for c in children
        )

        return store_and_profile(
            children,
            f"child_org_usages:{instance}",
            extra={
                "summary": {
                    "total_children": len(children),
                    "active": active,
                    "total_allocated_credits": total_allocated,
                    "total_credits_used": round(total_used, 2),
                }
            },
        )

    @mcp.tool()
    @tool_safe
    async def export_child_usage_report(
        instance: str,
        start_date: str = "",
        end_date: str = "",
        group_by: str = "day",
    ) -> str:
        """[READ] Export a detailed child-org usage report as CSV.

        Parent-only tool. Starts an async report generation job and polls
        until the CSV download URL is ready.

        Args:
            instance: Name of the registered parent Sumo Logic instance.
            start_date: Optional start date (YYYY-MM-DD).
            end_date: Optional end date (YYYY-MM-DD).
            group_by: Aggregation period: "day", "week", or "month". Default "day".
        """
        error = _require_parent(instance)
        if error:
            return error

        body: dict[str, Any] = {
            "reportType": "childDetailed",
            "groupBy": group_by,
        }
        if start_date:
            body["startDate"] = start_date
        if end_date:
            body["endDate"] = end_date

        resp_data = await request_json(
            instance, "POST", "/v1/account/usage/report", json=body
        )
        job_id = resp_data.get("jobId")
        if not job_id:
            return format_response(
                status="error",
                message=f"No jobId in response: {resp_data}",
            )

        for _ in range(24):
            await asyncio.sleep(5)
            status_data = await request_json(
                instance, "GET",
                f"/v1/account/usage/report/{job_id}/status",
            )
            status = status_data.get("status", "")
            if status == "Success":
                download_url = status_data.get("reportDownloadURL", "")
                return format_response(
                    data={
                        "job_id": job_id,
                        "status": "Success",
                        "download_url": download_url,
                    },
                    message=f"Report ready. Download URL (valid 10 min): {download_url}",
                )
            elif status == "Failed":
                return format_response(
                    status="error",
                    message=f"Report generation failed: {status_data.get('statusMessage', 'unknown')}",
                )

        return format_response(
            status="error",
            message=f"Report generation timed out after 2 minutes. Job ID: {job_id}",
        )
