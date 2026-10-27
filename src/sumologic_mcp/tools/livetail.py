"""Live Tail tool — stream recent log messages in real time."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..cache import cache
from ..client import request, request_json
from ..util import format_response, tool_safe
from ..multi import multi_instance

logger = logging.getLogger(__name__)

DEFAULT_DURATION = 10
MAX_DURATION = 30
DEFAULT_TAIL_MESSAGES = 5
POLL_INTERVAL = 1.0
_CT_JSON = {"Content-Type": "application/json"}


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def live_tail(
        instance: str,
        filter_query: str,
        duration_seconds: int = DEFAULT_DURATION,
        max_messages: int = 500,
        tail_messages: int = DEFAULT_TAIL_MESSAGES,
    ) -> str:
        """[READ] Start a Live Tail session and collect messages for a short duration.

        Opens a real-time tail of log messages matching the filter, polls for
        the specified duration, then closes the session. Returns metadata
        (total count, duration) and the last N raw messages inline. The full
        capture is cached — use query_cached(cache_id, limit, offset) to
        page through all collected messages.

        The filter uses the same syntax as the Sumo Logic search box but only
        metadata filters are supported (e.g. _sourceCategory, _source,
        _sourceHost, _sourceName, _collector, _collectorId). Full-text
        keywords and operators like "| where" are NOT supported.

        Args:
            instance: Name of the registered Sumo Logic instance.
            filter_query: Metadata filter (e.g. '_sourceCategory=/prod/firewall/paloalto').
            duration_seconds: How many seconds to collect messages. Default 10, max 30.
            max_messages: Maximum messages to capture. Default 500.
            tail_messages: Number of most recent messages to return inline. Default 5.
        """
        duration_seconds = min(max(1, duration_seconds), MAX_DURATION)
        logger.info(
            "live_tail: instance=%s filter=%r duration=%ds",
            instance, filter_query, duration_seconds,
        )

        tail_id: str | None = None
        try:
            create_resp = await request_json(
                instance, "POST", "/v1/livetail/session",
                json={"filter": filter_query, "isCLI": True},
            )

            if create_resp.get("error"):
                return format_response(
                    status="error",
                    message=create_resp.get("errorMessage", "Failed to create Live Tail session"),
                )

            tail_id = create_resp["id"]
            logger.info("live_tail session created: %s", tail_id)

            all_messages: list[str] = []
            offset = 0
            stopped = False

            # Bound the capture window by elapsed wall time — a fixed
            # iteration count overshoots duration_seconds because each
            # iteration also spends time on the poll HTTP round-trip.
            deadline = time.monotonic() + duration_seconds
            while time.monotonic() < deadline:
                await asyncio.sleep(POLL_INTERVAL)

                poll_resp = await request_json(
                    instance, "GET",
                    f"/v1/livetail/session/{tail_id}/latest/{offset}",
                    headers=_CT_JSON,
                )

                state = poll_resp.get("state", {})
                messages = poll_resp.get("messages", [])

                if messages:
                    for m in messages:
                        all_messages.append(m.get("payload", m.get("_raw", "")))
                    # /latest/{offset} is inclusive (returns messages with
                    # offset >= {offset}) and state.currentOffset is the
                    # offset of the last message returned, so the next poll
                    # starts at currentOffset + 1 (live-verified 2026-07-16).
                    # Each message also carries its own offset field — the
                    # fallback when currentOffset is absent, since advancing
                    # the previous offset by 1 would re-fetch the whole batch.
                    cur = state.get("currentOffset")
                    if cur is None:
                        cur = messages[-1].get("offset")
                    offset = (cur if cur is not None else offset) + 1

                if state.get("isStopped"):
                    stopped = True
                    break

                if len(all_messages) >= max_messages:
                    all_messages = all_messages[:max_messages]
                    break

            cache_items = [{"message": msg} for msg in all_messages]
            cache_id = cache.store(
                cache_items,
                f"livetail:{instance}:{filter_query}",
                ttl=600,
            )

            # [-0:] is the WHOLE list — tail_messages=0 must mean none inline.
            inline = all_messages[-tail_messages:] if (all_messages and tail_messages > 0) else []

            result: dict[str, Any] = {
                "status": "complete" if not stopped else "stopped",
                "filter": filter_query,
                "instance": instance,
                "duration_seconds": duration_seconds,
                "total_captured": len(all_messages),
                "truncated": len(all_messages) >= max_messages,
                "cache_id": cache_id,
                "tail_messages": inline,
            }
            return json.dumps(result, indent=2, default=str)

        finally:
            if tail_id:
                try:
                    await request(instance, "DELETE", f"/v1/livetail/session/{tail_id}", headers=_CT_JSON)
                    logger.info("live_tail session deleted: %s", tail_id)
                except Exception as e:
                    logger.warning("Failed to delete live_tail session %s: %s", tail_id, e)
