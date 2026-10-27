"""Scheduled view management tools.

Scheduled views continuously index the output of a query into a small
index queryable as ``_view=<indexName>``, backfilling from their start
time. They are the mechanism behind cheap long-range dashboards: panels
query the pre-aggregated view instead of re-scanning raw logs.

API surface: /v1/scheduledViews (list/create), /v1/scheduledViews/{id}
(get/update), plus disable/pause/start actions and a quota endpoint.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, paginate_token, request, request_json
from ..util import format_response, parse_time, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_destination_name, label_view_index
from ..multi import multi_instance, _resolve_targets, multi_instance_write
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)

_PARSING_MODES = {"AutoParse", "Manual"}
_BARE_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_TZ_OFFSET_RE = re.compile(r"[+-]\d{2}:\d{2}$")


def _validate_time_zone(tz: str, param: str = "time_zone") -> str:
    """Validate an IANA time zone name client-side.

    The API rejects bad zones, but a legible local error beats a 400.
    """
    from zoneinfo import ZoneInfo

    try:
        ZoneInfo(tz)
    except Exception:
        raise ValueError(
            f'{param} {tz!r} is not a valid IANA time zone '
            f'(e.g. "UTC", "America/New_York").'
        ) from None
    return tz


def _rfc3339_start_time(value: str) -> str:
    """Normalize a start_time argument to the RFC3339 form the API requires.

    Accepts relative ("-30d", "now"), bare date ("2026-01-01" → midnight
    UTC), or an absolute timestamp. Naive absolute timestamps get a "Z"
    appended; values that already carry Z or a ±HH:MM offset pass through.
    """
    v = value.strip()
    if v == "now" or v.startswith("-"):
        return parse_time(v) + "Z"  # parse_time output is naive UTC
    if _BARE_DATE_RE.match(v):
        return v + "T00:00:00Z"
    if "T" not in v:
        raise ValueError(
            f'start_time {v!r} — pass RFC3339 ("2026-01-01T00:00:00Z"), a '
            f'bare date ("2026-01-01"), or a relative time ("-30d").'
        )
    if v.endswith("Z") or _TZ_OFFSET_RE.search(v):
        return v
    return v + "Z"


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_scheduled_views(instance: str, max_results: int = 1000) -> str:
        """[READ] List all scheduled views with status and fill progress.

        A view's `indexName` is the value used after `_view=` in search
        queries — e.g., view `login_trends` is queried as `_view=login_trends`.
        `status` is one of NOT_STARTED, FILLING, COMPLETE, FAILED, PAUSED,
        STOPPED; `filledRanges` shows which time spans have been indexed.
        `totalMessageCount` lags reality — a search against `_view=<name>`
        is the ground truth for what the view contains.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max views to return. Default 1000.
        """
        result = await paginate_token(
            instance, "/v1/scheduledViews", items_key="data",
            max_items=max_results, page_size=100,
        )
        views = result.items
        return format_response(
            data={"scheduled_views": views, "count": len(views), "truncated": result.truncated},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_scheduled_view(instance: str, view_id: str) -> str:
        """[READ] Get a scheduled view's definition, status, and fill progress.

        Key response fields: `status` (NOT_STARTED/FILLING/COMPLETE/FAILED/
        PAUSED/STOPPED), `filledRanges` (time spans indexed so far — the way
        to watch a backfill), `error`, `retentionPeriod`. `totalMessageCount`
        lags reality — a search against `_view=<indexName>` is ground truth.

        Args:
            instance: Name of the registered Sumo Logic instance.
            view_id: The scheduled view's ID.
        """
        safe_id(view_id, "view_id")
        data = await request_json(instance, "GET", f"/v1/scheduledViews/{view_id}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_scheduled_view_quota(instance: str) -> str:
        """[READ] Get the org's scheduled-view quota (limit and remaining).

        Disabled views do not count against the quota (verified live
        2026-07-22), but their index names stay burned forever. Check
        remaining quota before fleet-wide view rollouts.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        data = await request_json(instance, "GET", "/v1/scheduledViews/quota")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard(
        "data_forwarding_id",
        "/v1/logsDataForwarding/destinations/{data_forwarding_id}",
        label_destination_name,
    )
    @write_tool
    async def create_scheduled_view(
        instance: str,
        query: str,
        index_name: str,
        start_time: str,
        retention_period: int = -1,
        parsing_mode: str = "Manual",
        time_zone: str = "UTC",
        data_forwarding_id: str = "",
    ) -> str:
        """[WRITE] Create a scheduled view. Requires confirmation before execution.

        The view continuously indexes the query's output into an index
        queryable as `_view=<index_name>`, backfilling from start_time
        (deep backfills scan raw data and cost scan credits).

        IMMUTABLE AFTER CREATE: query, index_name and start_time can never
        be changed, and there is no delete — disable_scheduled_view is
        permanent and burns the index name forever. ALWAYS run the query
        with run_search over a sample window first: a null aggregate input
        or a search-excluded partition yields a view that indexes zero rows
        forever without erroring. Aggregating queries may use only
        count/min/max/sum; give them a sub-day timeslice so dashboards can
        re-slice. Traps, backfill pace and the sum-of-counts pattern:
        sumo://reference/api-gotchas § Scheduled Views. After creation
        watch get_scheduled_view (status, filledRanges) and verify with a
        search against `_view=<index_name>`.

        Args:
            instance: Name of the registered Sumo Logic instance.
            query: The view's query (max 16384 chars). Immutable.
            index_name: Index name (max 255 chars), queried via `_view=`.
                Immutable, and burned forever if the view is ever disabled.
            start_time: Where backfill begins. RFC3339
                ("2026-01-01T00:00:00Z"), bare date ("2026-01-01" = midnight
                UTC), or relative ("-30d"). Immutable.
            retention_period: Days to retain view data, or -1 for the account
                default. Only relevant with multi-retention enabled.
            parsing_mode: "Manual" (default; no automatic field parsing) or
                "AutoParse" (parse JSON fields the query references).
            time_zone: IANA time zone for ingesting data. Default "UTC".
            data_forwarding_id: Optional data forwarding configuration ID.
        """
        if parsing_mode not in _PARSING_MODES:
            raise ValueError(
                f"parsing_mode {parsing_mode!r} — must be one of "
                f"{sorted(_PARSING_MODES)}."
            )
        _validate_time_zone(time_zone)
        normalized_start = _rfc3339_start_time(start_time)
        logger.info(
            "create_scheduled_view: instance=%s, index_name=%s, start=%s",
            instance, index_name, normalized_start,
        )
        body: dict[str, Any] = {
            "query": query,
            "indexName": index_name,
            "startTime": normalized_start,
            "retentionPeriod": retention_period,
            "parsingMode": parsing_mode,
            "timeZone": time_zone,
        }
        if data_forwarding_id:
            body["dataForwardingId"] = data_forwarding_id
        resp = await request(instance, "POST", "/v1/scheduledViews", json=body)
        ensure_success(resp)
        data = resp.json()
        vid = data.get("id", "unknown")
        logger.info("Scheduled view %r created (id=%s) on %s", index_name, vid, instance)
        return format_response(
            data=data,
            message=(
                f"Scheduled view '{index_name}' created (id={vid}), backfilling "
                f"from {normalized_start}. Watch progress with "
                f"get_scheduled_view; query it as _view={index_name}."
            ),
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_scheduled_view(
        instance: str,
        view_id: str,
        retention_period: int = 0,
        time_zone: str = "",
        data_forwarding_id: str = "",
        reduce_retention_period_immediately: bool = False,
        instances: str = "",
    ) -> str:
        """[WRITE] Update a scheduled view. Requires Teams approval.

        Only retention, time zone, and data forwarding can be changed —
        query, index name, and start time are immutable after creation
        (recreating under a new name is the only way to change them).

        Args:
            instance: Name of the registered Sumo Logic instance.
            view_id: The scheduled view's ID.
            retention_period: New retention in days. 0 to keep current, -1
                for account default.
            time_zone: New IANA time zone. Leave empty to keep current.
            data_forwarding_id: New data forwarding configuration ID. Leave
                empty to keep current.
            reduce_retention_period_immediately: Required by the API when
                lowering retention_period. False (default) means the
                reduction takes effect after 7 days; true deletes data older
                than the new retention immediately. Ignored when retention is
                unchanged or increased.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(view_id, "view_id")
        body: dict[str, Any] = {}
        if retention_period != 0:
            body["retentionPeriod"] = retention_period
            body["reduceRetentionPeriodImmediately"] = reduce_retention_period_immediately
        if time_zone:
            body["timeZone"] = _validate_time_zone(time_zone)
        if data_forwarding_id:
            body["dataForwardingId"] = data_forwarding_id

        if not body:
            return format_response(status="error", message="No changes specified.")

        target_names = _resolve_targets(instance, instances)

        # Capture each target view's identity and the CURRENT values of the
        # fields being changed BEFORE the card is sent (TOCTOU, 2026-08-28
        # review port from qualys-mcp): view IDs are per-instance, and a
        # retention reduction approved against a stale baseline deletes
        # different data than the approver saw.
        _BASELINE_FIELDS = {"retentionPeriod", "timeZone", "dataForwardingId"}
        approved_state: dict[str, dict[str, Any]] = {}
        for target in target_names:
            resp = await request(target, "GET", f"/v1/scheduledViews/{view_id}")
            if resp.status_code == 404:
                return format_response(
                    status="error",
                    message=(
                        f"Scheduled view {view_id} not found on instance "
                        f"'{target}' — view IDs are per-instance; verify with "
                        f"list_scheduled_views. No approval card was sent."
                    ),
                )
            ensure_success(resp)
            current = resp.json()
            approved_state[target] = {
                "indexName": current.get("indexName"),
                **{k: current.get(k) for k in _BASELINE_FIELDS if k in body},
            }

        async def _apply_one(name: str) -> dict[str, Any]:
            # Revalidate before mutating: same view, same baseline.
            resp = await request(name, "GET", f"/v1/scheduledViews/{view_id}")
            if resp.status_code == 404:
                raise RuntimeError(
                    f"NOT updated on '{name}': scheduled view {view_id} no "
                    f"longer exists — it vanished between approval and "
                    f"execution."
                )
            ensure_success(resp)
            current = resp.json()
            approved = approved_state.get(name, {})
            if current.get("indexName") != approved.get("indexName"):
                raise RuntimeError(
                    f"NOT updated on '{name}': view {view_id} now has index "
                    f"name {current.get('indexName')!r} but the approval card "
                    f"said {approved.get('indexName')!r} — re-run "
                    f"update_scheduled_view for a fresh card."
                )
            drifted = sorted(
                k for k in approved
                if k != "indexName" and current.get(k) != approved.get(k)
            )
            if drifted:
                raise RuntimeError(
                    f"NOT updated on '{name}': the current value(s) of "
                    f"{drifted} changed after the approval card was issued "
                    f"(someone else modified the view) — re-run "
                    f"update_scheduled_view against the current state."
                )
            put_resp = await request(
                name, "PUT", f"/v1/scheduledViews/{view_id}", json=body
            )
            ensure_success(put_resp)
            logger.info("Scheduled view %s updated on %s", view_id, name)
            return put_resp.json()

        # Irreversible: retention reductions delete view data (after 7 days, or
        # immediately) — same irreversibility as update_partition.
        return await multi_instance_write(
            tool_name="update_scheduled_view",
            action_summary=f"update_scheduled_view({view_id}, {body})",
            parameters={
                "view_id": view_id, **body,
                "current_state": approved_state, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"view_id": view_id},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def disable_scheduled_view(
        instance: str,
        view_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Permanently disable a scheduled view. Requires Teams approval.

        THIS IS IRREVERSIBLE. A disabled view can never be re-enabled, and
        its index name is burned forever — no future view can reuse it.
        There is no true delete for scheduled views; this is as close as the
        API gets. To stop a view temporarily, use pause_scheduled_view
        instead.

        Args:
            instance: Name of the registered Sumo Logic instance.
            view_id: The scheduled view's ID to disable.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(view_id, "view_id")
        target_names = _resolve_targets(instance, instances)

        # Identity capture before the card (TOCTOU, 2026-08-28 review port
        # from qualys-mcp): disabling burns the index name forever, so the
        # card must say which index name each per-instance ID resolves to.
        approved_names: dict[str, Any] = {}
        for target in target_names:
            resp = await request(target, "GET", f"/v1/scheduledViews/{view_id}")
            if resp.status_code == 404:
                return format_response(
                    status="error",
                    message=(
                        f"Scheduled view {view_id} not found on instance "
                        f"'{target}' — view IDs are per-instance; verify with "
                        f"list_scheduled_views. No approval card was sent."
                    ),
                )
            ensure_success(resp)
            approved_names[target] = resp.json().get("indexName")

        async def _apply_one(name: str) -> dict[str, Any]:
            # Revalidate before the irreversible disable.
            resp = await request(name, "GET", f"/v1/scheduledViews/{view_id}")
            if resp.status_code == 404:
                return {
                    "status": "success",
                    "message": (
                        f"Scheduled view {view_id} no longer exists on "
                        f"'{name}' — nothing to disable."
                    ),
                }
            ensure_success(resp)
            current_index = resp.json().get("indexName")
            if current_index != approved_names.get(name):
                raise RuntimeError(
                    f"NOT disabled on '{name}': view {view_id} now has index "
                    f"name {current_index!r} but the approval card said "
                    f"{approved_names.get(name)!r} — re-run "
                    f"disable_scheduled_view for a fresh card."
                )
            dis_resp = await request(
                name, "DELETE", f"/v1/scheduledViews/{view_id}/disable"
            )
            ensure_success(dis_resp)
            logger.info("Scheduled view %s (%s) disabled on %s", view_id, current_index, name)
            return {"status": "success", "index_name": current_index}

        # Irreversible: disabling is permanent — the view cannot be re-enabled
        # and the index name can never be reused.
        return await multi_instance_write(
            tool_name="disable_scheduled_view",
            action_summary=f"disable_scheduled_view({view_id})",
            parameters={
                "view_id": view_id,
                "index_names": approved_names,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"view_id": view_id},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("view_id", "/v1/scheduledViews/{view_id}", label_view_index)
    @write_tool
    async def pause_scheduled_view(instance: str, view_id: str) -> str:
        """[WRITE] Pause a scheduled view. Requires confirmation before execution.

        Reversible — the view stops indexing new data until started again
        with start_scheduled_view. On restart, processing resumes from where
        it paused (expect a catch-up delay). For permanent removal see
        disable_scheduled_view.

        Args:
            instance: Name of the registered Sumo Logic instance.
            view_id: The scheduled view's ID to pause.
        """
        safe_id(view_id, "view_id")
        data = await request_json(
            instance, "POST", f"/v1/scheduledViews/{view_id}/pause"
        )
        logger.info("Scheduled view %s paused on %s", view_id, instance)
        return format_response(
            data=data,
            message=f"Scheduled view {view_id} paused. Resume with start_scheduled_view.",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("view_id", "/v1/scheduledViews/{view_id}", label_view_index)
    @write_tool
    async def start_scheduled_view(instance: str, view_id: str) -> str:
        """[WRITE] Start or resume a scheduled view. Requires confirmation before execution.

        Resumes a paused view (processing continues from where it paused,
        with a catch-up delay) or starts one that has not begun filling.

        Args:
            instance: Name of the registered Sumo Logic instance.
            view_id: The scheduled view's ID to start.
        """
        safe_id(view_id, "view_id")
        data = await request_json(
            instance, "POST", f"/v1/scheduledViews/{view_id}/start"
        )
        logger.info("Scheduled view %s started on %s", view_id, instance)
        return format_response(
            data=data,
            message=f"Scheduled view {view_id} started.",
        )
