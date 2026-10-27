"""Health event tools."""

from __future__ import annotations

import json
import logging

from mcp.server.fastmcp import FastMCP

from ..client import request_json
from ..cache import store_and_profile
from ..util import tool_safe
from ..multi import multi_instance

logger = logging.getLogger(__name__)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_health_events(
        instance: str,
        limit: int = 1000,
    ) -> str:
        """[READ] List all unresolved health events for the account.

        Returns collector/source errors such as offline collectors,
        file-not-found errors, permission denied, throttling, etc.

        Args:
            instance: Name of the registered Sumo Logic instance.
            limit: Max events to return (1-1000). Default 1000.
        """
        logger.info("list_health_events: instance=%s limit=%d", instance, limit)
        all_events: list[dict] = []
        token: str | None = None

        while True:
            params: dict[str, str | int] = {"limit": min(limit, 1000)}
            if token:
                params["token"] = token

            data = await request_json(
                instance, "GET", "/v1/healthEvents", params=params,
            )

            events = data.get("data", [])
            all_events.extend(events)
            if not events:
                break  # progress guard — never loop on an empty page

            token = data.get("next")
            if not token or len(all_events) >= limit:
                break

        all_events = all_events[:limit]

        for evt in all_events:
            res = evt.get("resourceIdentity", {})
            details = evt.get("details", {})
            evt["_summary"] = (
                f"[{evt.get('severityLevel', '?')}] "
                f"{evt.get('eventName', '?')} — "
                f"{res.get('type', '?')}: {res.get('name', '?')} "
                f"(id={res.get('id', '?')}) — "
                f"{details.get('error', '')}"
            )

        logger.info("list_health_events: %d events", len(all_events))
        return store_and_profile(
            all_events, f"health_events:{instance}",
            extra={"summary": {"total": len(all_events)}},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_health_events_for_resource(
        instance: str,
        resource_id: str,
        resource_type: str = "Collector",
        limit: int = 100,
    ) -> str:
        """[READ] Get health events for specific resources.

        Fetches unresolved health events for one or more resource IDs.
        Useful for checking a specific collector or source for errors.

        Args:
            instance: Name of the registered Sumo Logic instance.
            resource_id: Comma-separated resource IDs (collector or source IDs).
            resource_type: Resource type — Collector, Source, IngestBudget, or Organisation. Default Collector.
            limit: Max events to return (1-1000). Default 100.
        """
        logger.info(
            "get_health_events_for_resource: instance=%s ids=%s type=%s",
            instance, resource_id, resource_type,
        )
        identities = [
            {"id": rid.strip(), "type": resource_type}
            for rid in resource_id.split(",")
        ]

        all_events: list[dict] = []
        token: str | None = None

        while True:
            params: dict[str, str | int] = {"limit": min(limit, 1000)}
            if token:
                params["token"] = token

            data = await request_json(
                instance, "POST", "/v1/healthEvents/resources",
                params=params,
                json={"data": identities},
            )

            events = data.get("data", [])
            all_events.extend(events)
            if not events:
                break  # progress guard — never loop on an empty page

            token = data.get("next")
            if not token or len(all_events) >= limit:
                break

        truncated = bool(token) and len(all_events) >= limit
        all_events = all_events[:limit]

        for evt in all_events:
            res = evt.get("resourceIdentity", {})
            details = evt.get("details", {})
            evt["_summary"] = (
                f"[{evt.get('severityLevel', '?')}] "
                f"{evt.get('eventName', '?')} — "
                f"{res.get('type', '?')}: {res.get('name', '?')} "
                f"(id={res.get('id', '?')}) — "
                f"{details.get('error', '')}"
            )

        logger.info("get_health_events_for_resource: %d events", len(all_events))
        return store_and_profile(
            all_events, f"health_events:{instance}",
            truncated=truncated,
            extra={"summary": {"total": len(all_events)}},
        )
