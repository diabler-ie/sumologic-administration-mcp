"""Asynchronous (background) search tools.

start_search returns a search_id immediately while the search job(s) run in
background tasks on the server's event loop. Collect with check_searches /
await_searches, or arm the returned watch_command with run_in_background to
be notified on completion. Results follow the same cache pattern as
run_search: anything over 50KB lands in the response cache for query_cached
retrieval (with a 30-minute TTL, since collection is deferred by design).
"""

from __future__ import annotations

import json
import logging
import time
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..cache import CACHE_THRESHOLD_BYTES
from ..config import registry
from ..multi import _resolve_instances
from ..query_lint import format_lint_warning, lint_query
from ..search_jobs import manager, SearchHandle, SubJob
from ..util import format_response, parse_id_list, parse_time, tool_safe

logger = logging.getLogger(__name__)

MAX_TIMEOUT_SECONDS = 3600
MAX_AWAIT_SECONDS = 600

_SEARCH_ID_EXAMPLE = "sj_a3ec0c7926,sj_59b1224f14"


def _format_subjob(sub: SubJob, include_results: bool) -> dict[str, Any]:
    entry: dict[str, Any] = {"state": sub.state}
    if sub.state in ("queued", "running") and sub.progress:
        entry["progress"] = {
            k: sub.progress[k]
            for k in ("job_state", "message_count", "record_count", "elapsed_seconds")
            if k in sub.progress
        }
    if sub.error:
        entry["error"] = sub.error
    if sub.result_summary:
        entry["summary"] = sub.result_summary
    if sub.cache_id:
        entry["cache_id"] = sub.cache_id
        entry["note"] = "Results cached — retrieve with query_cached(cache_id, fields, filter)."
        if include_results and sub.profile:
            entry["profile"] = {
                k: sub.profile[k]
                for k in ("schema", "sample", "item_count", "expires_in_seconds")
                if k in sub.profile
            }
    if sub.results_inline is not None:
        if include_results:
            entry["results"] = sub.results_inline
        else:
            entry["results_available"] = len(sub.results_inline)
    return entry


def _collection_response(
    handles: list[SearchHandle], include_results: bool,
    *, message: str | None = None, **extra: Any,
) -> str:
    """Bound the serialized envelope, including cache profiles and metadata.

    Spill the largest inline results or omit the largest profile's schema
    and sample until the actual response fits. Cache IDs and summaries stay
    available; profile trimming affects this response, never the cache.
    """
    searches = [_format_handle(h, include_results) for h in handles]
    data = {**extra, "searches": searches}
    while True:
        response = format_response(data=data, message=message)
        if len(response) <= CACHE_THRESHOLD_BYTES:
            return response
        candidates = []
        for handle, formatted in zip(handles, searches):
            for name, sub in handle.subjobs.items():
                entry = formatted["instances"][name]
                for key in ("results", "profile"):
                    value = entry.get(key)
                    if value is None:
                        continue
                    if key == "profile" and not any(k in value for k in ("schema", "sample")):
                        continue
                    size = len(json.dumps(value, default=str))
                    candidates.append((size, key, handle, sub, formatted, name))
        if not candidates:
            return format_response(
                status="error",
                message="Search metadata exceeds 50KB. Request fewer search_ids or inspect one search at a time.",
            )
        _, key, handle, sub, formatted, name = max(candidates, key=lambda item: item[0])
        if key == "results":
            manager.spill_inline_results(handle, sub)
            formatted["instances"][name] = _format_subjob(sub, include_results)
        else:
            profile = formatted["instances"][name]["profile"]
            profile.pop("schema", None)
            profile.pop("sample", None)
            profile["details_omitted"] = True


def _format_handle(handle: SearchHandle, include_results: bool) -> dict[str, Any]:
    query = handle.query
    return {
        "search_id": handle.search_id,
        "overall": handle.overall,
        "query": query if len(query) <= 200 else query[:200] + "...",
        "time_range": {"from": handle.from_time, "to": handle.to_time},
        "age_seconds": round(time.time() - handle.created_at, 1),
        "instances": {
            name: _format_subjob(sub, include_results)
            for name, sub in handle.subjobs.items()
        },
    }


def _lookup_handles(search_ids: str) -> tuple[list[SearchHandle], dict[str, str]]:
    """Resolve a search_ids argument into handles + per-id error messages.

    Accepts comma-separated ids or a JSON array of strings; malformed input
    raises ValueError instead of splitting into bracket-junk ids that would
    all fail lookup individually.
    """
    handles: list[SearchHandle] = []
    errors: dict[str, str] = {}
    for sid in parse_id_list(search_ids, param="search_ids", example=_SEARCH_ID_EXAMPLE):
        try:
            handles.append(manager.get(sid))
        except KeyError as e:
            errors[sid] = e.args[0]
    return handles, errors


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    async def start_search(
        query: str,
        instance: str = "",
        from_time: str = "-24h",
        to_time: str = "now",
        timezone: str = "UTC",
        max_results: int = 500,
        timeout_seconds: int = 1800,
        instances: str = "",
    ) -> str:
        """[READ] Start a search in the background and return a handle immediately.

        Unlike run_search, this does NOT block until the search finishes.
        The search job(s) run inside the server; collect results later with
        await_searches / check_searches, or run the returned watch_command
        with the Bash tool and run_in_background=true to be notified when
        every instance finishes (success or failure) without polling.

        WHEN TO USE: wide time ranges ("-30d" hunts), fleet-wide fan-outs
        (instances="all"), or any search you expect to outlive your patience.
        For quick interactive queries, run_search is still the better tool —
        no handle round-trip.

        Results over 50KB are cached with a 30-minute TTL — retrieve with
        query_cached(cache_id). Smaller results are returned inline by
        await_searches / check_searches(include_results=true).

        Args:
            query: Sumo Logic search query string.
            instance: Name of a single registered instance. Required unless
                      `instances` is set.
            from_time: Start time — relative ("-1h", "-30d") or ISO 8601. Default "-24h".
            to_time: End time — relative ("now") or ISO 8601. Default "now".
            timezone: IANA zone (e.g. "America/Chicago") that from_time/to_time
                      are interpreted in; relative values are computed in
                      it. Default "UTC".
            max_results: Maximum results to return per instance. Default 500.
            timeout_seconds: Max seconds the background job waits for Sumo to
                             finish gathering before returning partial results.
                             Default 1800 (nothing is blocked while it runs),
                             capped at 3600.
            instances: Comma-separated instance names or "all" for a
                       fleet-wide fan-out. One search_id covers the whole
                       batch, with per-instance sub-job states.
        """
        if instances:
            target_names = _resolve_instances(instances)
        elif instance:
            registry.get(instance)  # raises with a helpful message if unknown
            target_names = [instance]
        else:
            return format_response(
                status="error",
                message="Provide `instance` (single) or `instances` (comma-separated or \"all\").",
            )

        # Validate time strings eagerly — inside the background task the
        # error would only surface later as a failed sub-job.
        parse_time(from_time, timezone)
        parse_time(to_time, timezone)
        timeout_seconds = max(30, min(timeout_seconds, MAX_TIMEOUT_SECONDS))

        handle = manager.start(
            target_names,
            query=query,
            from_time=from_time,
            to_time=to_time,
            timezone=timezone,
            max_results=max_results,
            timeout_seconds=timeout_seconds,
        )
        data: dict[str, Any] = {
            "search_id": handle.search_id,
            "overall": handle.overall,
            "instances": target_names,
            "status_file": str(manager.status_path(handle.search_id)),
            "watch_command": manager.watch_command(handle.search_id),
        }
        # Surface lint findings NOW, while the job runs — by collection
        # time a silently-zeroed scan is indistinguishable from no data.
        lint = lint_query(query)
        if lint:
            data["warning"] = format_lint_warning(lint)
        return format_response(
            status="success",
            data=data,
            message=(
                f"Search started in the background across {len(target_names)} "
                f"instance(s). To be notified when it finishes, run the "
                f"watch_command with the Bash tool and run_in_background=true "
                f"(one notification when all instances land, success or "
                f"failure). Or poll with check_searches / block with "
                f"await_searches. Do NOT call check_searches in a loop."
            ),
        )

    @mcp.tool()
    @tool_safe
    async def check_searches(search_ids: str = "", include_results: bool = False) -> str:
        """[READ] Check the status of background searches started with start_search.

        Non-blocking snapshot: per-instance sub-job states plus live progress
        (Sumo job state, message/record counts, elapsed) for running ones and
        result summaries (+ cache_id) for finished ones. Prefer the
        watch_command from start_search over calling this in a loop.
        Combined responses fit 50KB; large batches may omit profile details
        while retaining cache IDs for query_cached retrieval.

        Args:
            search_ids: Search ids to check — comma-separated
                        ("sj_a3ec0c7926,sj_59b1224f14") or a JSON array of
                        strings. Empty = all active and recently finished
                        searches.
            include_results: When true, include inline results (small result
                             sets) and the cache profile (schema + sample)
                             for cached ones. Default false keeps the
                             response lean for polling.
        """
        if search_ids:
            handles, errors = _lookup_handles(search_ids)
            if errors and not handles:
                return format_response(
                    status="error",
                    data={"errors": errors},
                    message=(
                        "None of the requested search_ids matched a known "
                        "search. Use the ids returned by start_search."
                    ),
                )
        else:
            handles, errors = manager.list(), {}

        message = None
        if errors:
            message = f"{len(errors)} search_id(s) were unknown — see data.errors."
        if not handles and not errors:
            message = "No background searches active or recent."
        return _collection_response(
            handles, include_results, message=message, **({"errors": errors} if errors else {}),
        )

    @mcp.tool()
    @tool_safe
    async def await_searches(search_ids: str, timeout_seconds: int = 60) -> str:
        """[READ] Block until the given background searches finish, then return results.

        The collection call: waits (up to timeout_seconds) for every
        sub-job of the listed searches to reach a terminal state, then
        returns full results — inline for small result sets, cache profile
        (schema + sample + cache_id) for cached ones. Use after you've run
        out of other work; if the timeout hits, some searches are still
        running — call again or fall back to the watch_command.
        Combined responses fit 50KB; large batches may omit profile details
        while retaining cache IDs for query_cached retrieval.

        Args:
            search_ids: Search ids from start_search — comma-separated
                        ("sj_a3ec0c7926,sj_59b1224f14") or a JSON array of
                        strings. Required.
            timeout_seconds: Max seconds to block. Default 60, capped at 600.
        """
        handles, errors = _lookup_handles(search_ids)
        if not handles and not errors:
            return format_response(
                status="error",
                message="search_ids is required (comma-separated ids from start_search).",
            )
        if not handles:
            return format_response(
                status="error",
                data={"errors": errors},
                message=(
                    "None of the requested search_ids matched a known search — "
                    "nothing was awaited. Use the ids returned by start_search."
                ),
            )

        timeout_seconds = max(1, min(timeout_seconds, MAX_AWAIT_SECONDS))
        all_done = await manager.wait(handles, timeout=timeout_seconds)

        message = (
            "All searches finished." if all_done else
            f"Timed out after {timeout_seconds}s with sub-jobs still running — "
            f"call await_searches again, or use the watch_command from "
            f"start_search with run_in_background."
        )
        if errors:
            message += f" {len(errors)} search_id(s) were unknown — see data.errors."
        return _collection_response(
            handles, True, message=message, all_done=all_done,
            **({"errors": errors} if errors else {}),
        )

    @mcp.tool()
    @tool_safe
    async def cancel_search(search_id: str, instance: str = "") -> str:
        """[READ] Cancel a background search — the whole batch or one instance.

        Cancelling deletes the underlying Sumo Logic search job(s), freeing
        the org's concurrent-search-job slots. Sub-jobs that already
        finished keep their results (cached or inline) untouched.

        Args:
            search_id: The search_id from start_search. Exactly one.
            instance: Cancel only this instance's sub-job. Empty = cancel
                      every in-flight sub-job in the batch.
        """
        ids = parse_id_list(search_id, param="search_id", example="sj_a3ec0c7926")
        if len(ids) != 1:
            return format_response(
                status="error",
                message=f"cancel_search takes exactly one search_id, got {len(ids)}.",
            )
        handle = manager.get(ids[0])
        cancelled = manager.cancel(ids[0], instance=instance)
        # Give cancellation a moment to settle so the reported states are final.
        await manager.wait([handle], timeout=5)
        return format_response(
            data=_format_handle(handle, include_results=False),
            message=(
                f"Cancelled {len(cancelled)} in-flight sub-job(s): {', '.join(cancelled)}."
                if cancelled else
                "Nothing to cancel — all sub-jobs already finished."
            ),
        )
