"""CSE Insight, Signal, and Record Count tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_cse
from ..cache import store_and_profile
from ..util import format_response, parse_bool_arg, parse_id_list, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_cse_name, label_insight
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, verify_identity, label_fetcher,
)
from ..approval import confirm_with_user
from .cse_common import _build_query_string, _filter_by_time, _parse_q_clauses, _filter_by_q

logger = logging.getLogger(__name__)

_VALID_SEVERITIES = frozenset({"LOW", "MEDIUM", "HIGH", "CRITICAL"})


def _severity_error(value: str) -> str | None:
    """Return an error message if `value` is not a valid insight severity.

    Validated client-side so a typo fails legibly instead of surfacing as
    an opaque API error (repo design rule: no silent no-ops).
    """
    if value.strip().upper() in _VALID_SEVERITIES:
        return None
    return (
        f"severity {value!r} is not one of LOW, MEDIUM, HIGH, CRITICAL."
    )


def register_tools(mcp: FastMCP) -> None:

    # --- Insights ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_insights(
        instance: str,
        q: str = "",
        from_time: str = "",
        to_time: str = "",
        max_results: int = 100,
    ) -> str:
        """[READ] List CSE insights with optional query and time range filters.

        Args:
            instance: Name of the registered Sumo Logic instance.
            q: Sumo CSE search DSL. Plain string values must be quoted:
               `ruleId:"MATCH-S00150"`, `status:"new"`. Bare numbers/booleans
               and operator forms pass through unquoted: `severity:>5`,
               `confidence:5..10`, `suppressed:false`. Prefix a clause with
               `-` to negate it: `-status:"closed"`. Clauses are
               whitespace-separated (the tool normalizes field casing and
               quoting before sending). Optional.
            from_time: Only return insights created after this time. Relative ("-7d",
                       "-24h") or ISO 8601. Optional — omit for no lower bound.
            to_time: Only return insights created before this time. Relative ("now")
                     or ISO 8601. Optional — omit for no upper bound.
            max_results: Max insights to return after time filtering. Default 100.
        """
        api_q, client_filters = _parse_q_clauses(q)
        params = _build_query_string({"q": api_q})
        path = f"/sec/v1/insights?{params}" if params else "/sec/v1/insights"
        needs_client_filter = bool(from_time or to_time or client_filters)
        fetch_limit = max(max_results * 5, 500) if needs_client_filter else max_results
        result = await paginate_cse(instance, path, max_items=fetch_limit)
        insights = result.items

        # Apply client-side q filters (resolution, assignedTo, etc.)
        if client_filters:
            insights = _filter_by_q(insights, client_filters)

        # Apply time range filter
        if from_time or to_time:
            pre_filter = len(insights)
            insights = _filter_by_time(insights, from_time, to_time)
            logger.info(
                "list_insights: time filter %s..%s reduced %d → %d insights",
                from_time or "*", to_time or "*", pre_filter, len(insights),
            )

        # Enforce max_results after client-side filtering
        matched = len(insights)
        if matched > max_results:
            insights = insights[:max_results]

        extra: dict[str, Any] = {}
        if from_time or to_time:
            extra["time_filter"] = {
                "from": from_time or "(none)",
                "to": to_time or "(none)",
                "matched": matched,
                "returned": len(insights),
            }
        if matched > max_results:
            extra["truncated_to_max_results"] = True
        if result.truncated and (from_time or to_time):
            extra["warning"] = (
                f"The raw fetch hit its limit ({fetch_limit} insights, newest-first) "
                f"before the time filter was applied. The requested window may extend "
                f"beyond the fetch horizon, so few/zero matches can be a fetch-depth "
                f"artifact rather than a true absence. Raise max_results or narrow "
                f"the time range."
            )
        return store_and_profile(insights, f"insights:{instance}", truncated=result.truncated, extra=extra or None)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_insight(instance: str, insight_id: str) -> str:
        """[READ] Get full insight details including associated signals and entities.

        Args:
            instance: Name of the registered Sumo Logic instance.
            insight_id: The insight's ID.
        """
        safe_id(insight_id, "insight_id")
        data = await request_json(
            instance, "GET",
            f"/sec/v1/insights/{insight_id}",
        )
        insight = data.get("data", data)
        return format_response(data=insight)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_insight_comments(instance: str, insight_id: str) -> str:
        """[READ] Get analyst comments on an insight.

        Comments contain the analyst's investigation notes — the rationale
        behind a closure (False Positive / No Action / Resolved), context
        about the entity, references to related cases, and follow-up
        actions. Useful for understanding why an insight was closed as it
        was, especially when planning tuning expressions based on closure
        patterns.

        Each comment has: id, author.username, timestamp (ISO 8601), body.

        Args:
            instance: Name of the registered Sumo Logic instance.
            insight_id: The insight's ID (UUID format, not readableId).
        """
        safe_id(insight_id, "insight_id")
        data = await request_json(
            instance, "GET",
            f"/sec/v1/insights/{insight_id}/comments",
        )
        payload = data.get("data", data)
        comments = payload.get("comments", payload) if isinstance(payload, dict) else payload
        return format_response(data=comments)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("insight_id", "/sec/v1/insights/{insight_id}", label_cse_name)
    @write_tool
    async def add_insight_comment(
        instance: str,
        insight_id: str,
        comment: str,
    ) -> str:
        """[WRITE] Add an analyst comment to an insight. Requires confirmation before execution.

        Posts an investigation note to the insight's comment thread —
        triage rationale, entity context, references to related cases.
        The comment is attributed to the API credential's user.

        Args:
            instance: Name of the registered Sumo Logic instance.
            insight_id: The insight's ID (UUID format, not the numeric
                readableId). Use list_insights to find the UUID.
            comment: The comment text to post. Must be non-empty.
        """
        safe_id(insight_id, "insight_id")
        comment = comment.strip()
        if not comment:
            return format_response(
                status="error",
                message="comment must be non-empty.",
            )
        resp = await request(
            instance, "POST",
            f"/sec/v1/insights/{insight_id}/comments",
            json={"body": comment},
        )
        ensure_success(resp)
        logger.info("Comment added to insight %s", insight_id)
        data = resp.json()
        return format_response(
            data=data.get("data", data),
            message=f"Comment added to insight {insight_id}.",
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_insight_status(
        instance: str,
        insight_id: str,
        status: str,
        resolution: str = "",
        instances: str = "",
    ) -> str:
        """[WRITE] Update the status of an insight. Requires Teams approval.

        The insight (readable ID and name) is resolved on every target
        before the approval card is sent, a fan-out is refused when the ID
        names different insights across targets, and the insight is
        re-verified immediately before each write.

        Args:
            instance: Name of the registered Sumo Logic instance.
            insight_id: The insight's ID.
            status: New status — "new", "inprogress", or "closed".
            resolution: Resolution reason — required when status is "closed".
                Values: "Resolved", "False Positive", "No Action", "Duplicate".
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(insight_id, "insight_id")

        # Validate before the approval round-trip so bad calls fail fast
        # without consuming an approval card.
        valid_statuses = ("new", "inprogress", "closed")
        status = status.strip().lower()
        if status not in valid_statuses:
            return format_response(
                status="error",
                message=(
                    f"Invalid status {status!r}. Valid values: "
                    f"{', '.join(valid_statuses)}."
                ),
            )
        if status == "closed" and not resolution:
            return format_response(
                status="error",
                message=(
                    "resolution is required when status is 'closed'. "
                    'Values: "Resolved", "False Positive", "No Action", "Duplicate".'
                ),
            )

        target_names = _resolve_targets(instance, instances)
        body: dict[str, Any] = {"status": status}
        if resolution:
            body["resolution"] = resolution

        fetch_insight = label_fetcher(f"/sec/v1/insights/{insight_id}", label_insight)
        what = f"insight {insight_id}"
        approved, ident_error = await capture_identities(
            target_names, fetch_insight, what=what, must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected = approved[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            await verify_identity(
                name, fetch_insight, approved[name], what=what,
                tool_name="update_insight_status",
            )
            resp = await request(
                name, "PUT",
                f"/sec/v1/insights/{insight_id}/status",
                json=body,
            )
            ensure_success(resp)
            logger.info("Insight %s (%s) status updated to %r on %s", insight_id, expected, status, name)
            return resp.json()

        return await multi_instance_write(
            tool_name="update_insight_status",
            action_summary=f"update_insight_status({insight_id} '{expected}', status={status!r}, resolution={resolution!r})",
            parameters={
                "insight_id": insight_id, "insight": expected, "status": status,
                "resolution": resolution, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"insight_id": insight_id, "status": status},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("insight_id", "/sec/v1/insights/{insight_id}", label_cse_name)
    @write_tool
    async def update_insight_assignee(
        instance: str,
        insight_id: str,
        assignee_type: str,
        assignee_value: str,
    ) -> str:
        """[WRITE] Assign an insight to a user or team. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            insight_id: The insight's ID (UUID format, not the numeric
                readableId). Use list_insights to find the UUID.
            assignee_type: Either "USER" or "TEAM".
            assignee_value: For USER: the Sumo Logic login email (e.g.
                "user@example.com"), NOT a user ID. For TEAM: the team name.
                Use list_users to find the correct email if unsure.
        """
        logger.info("update_insight_assignee: instance=%s, insight=%s, assignee=%s:%s", instance, insight_id, assignee_type, assignee_value)
        safe_id(insight_id, "insight_id")
        body = {"assignee": {"type": assignee_type, "value": assignee_value}}
        resp = await request(
            instance, "PUT",
            f"/sec/v1/insights/{insight_id}/assignee",
            json=body,
        )
        ensure_success(resp)
        logger.info("Insight %s assigned to %s", insight_id, assignee_value)
        return format_response(data=resp.json(), message=f"Insight {insight_id} assigned to {assignee_value}.")

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("rule_ids", "/sec/v1/rules/{rule_ids}", label_cse_name, many=True)
    @write_tool
    async def create_custom_insight(
        instance: str,
        name: str,
        description: str,
        severity: str,
        rule_ids: str = "[]",
        signal_names: str = "[]",
        tags: str = "[]",
        ordered: bool = False,
        enabled: bool = True,
        dynamic_severity: str = "[]",
    ) -> str:
        """[WRITE] Create a custom insight configuration. Requires confirmation.

        Custom insights fire when signals from the specified rules/names occur
        on the same entity within the detection window.

        IMPORTANT — AND logic: when multiple rule_ids are listed, signals from
        ALL rules must fire on the same entity to trigger the insight. For
        independent detections (OR logic), create separate custom insights.
        A single rule_id creates an insight every time that rule fires —
        equivalent to "Generate Insight Directly" (which is UI-only).

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the insight (e.g. "Honeypot Account Compromised").
            description: Description of what this insight represents.
            severity: Insight severity — "LOW", "MEDIUM", "HIGH", or "CRITICAL".
            rule_ids: Rule IDs whose signals should trigger this insight —
                      JSON array ('["LEGACY-U00003"]') or comma-separated
                      ("LEGACY-U00003,MATCH-S00402"). Default "[]".
                      IMPORTANT: Rule IDs are NOT portable across instances — verify by name before fan-out.
            signal_names: JSON array of signal name patterns to match
                          (e.g. '["Honeypot Account Activity*"]'). Default "[]".
            tags: JSON array of tag strings. Default "[]".
            ordered: If true, signals must occur in the order listed. Default false.
                     Only meaningful with multiple rule_ids/signal_names.
            enabled: Whether the custom insight is enabled. Default true.
            dynamic_severity: JSON array of severity overrides based on signal
                              severity (e.g. '[{"minimumSignalSeverity": 8,
                              "insightSeverity": "CRITICAL"}]'). Default "[]".
        """
        logger.info("create_custom_insight: instance=%s, name=%r", instance, name)
        sev_err = _severity_error(severity)
        if sev_err:
            return format_response(status="error", message=sev_err)
        fields: dict[str, Any] = {
            "name": name,
            "description": description,
            "severity": severity.upper(),
            "ordered": ordered,
            "enabled": enabled,
            "tags": json.loads(tags),
        }
        parsed_rule_ids = parse_id_list(rule_ids)
        parsed_signal_names = json.loads(signal_names)
        if parsed_rule_ids:
            fields["ruleIds"] = parsed_rule_ids
        if parsed_signal_names:
            fields["signalNames"] = parsed_signal_names
        if not parsed_rule_ids and not parsed_signal_names:
            return format_response(
                status="error",
                message="At least one of rule_ids or signal_names must be provided.",
            )
        parsed_dynamic = json.loads(dynamic_severity)
        if parsed_dynamic:
            fields["dynamicSeverity"] = parsed_dynamic

        resp = await request(
            instance, "POST",
            "/sec/v1/custom-insights",
            json={"fields": fields},
        )
        ensure_success(resp)
        data = resp.json().get("data", resp.json())
        ci_id = data.get("id", "unknown")
        logger.info("Custom insight %r created (id=%s)", name, ci_id)
        return format_response(
            data=data,
            message=f"Custom insight '{name}' created (id={ci_id}).",
        )

    # --- Custom Insights (configurations) ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_custom_insights(
        instance: str,
        max_results: int = 100,
    ) -> str:
        """[READ] List custom insight configurations.

        Custom insights define which signals should automatically create an
        insight. Returns configurations (not triggered insights).

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max items to return. Default 100.
        """
        result = await paginate_cse(instance, "/sec/v1/custom-insights", max_items=max_results)
        return store_and_profile(result.items, f"custom_insights:{instance}", truncated=result.truncated)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_custom_insight(instance: str, custom_insight_id: str) -> str:
        """[READ] Get a custom insight configuration by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            custom_insight_id: The custom insight's ID.
        """
        safe_id(custom_insight_id, "custom_insight_id")
        data = await request_json(
            instance, "GET",
            f"/sec/v1/custom-insights/{custom_insight_id}",
        )
        return format_response(data=data.get("data", data))

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("custom_insight_id", "/sec/v1/custom-insights/{custom_insight_id}", label_cse_name)
    @identity_guard("rule_ids", "/sec/v1/rules/{rule_ids}", label_cse_name, many=True)
    @write_tool
    async def update_custom_insight(
        instance: str,
        custom_insight_id: str,
        name: str = "",
        description: str = "",
        severity: str = "",
        rule_ids: str = "",
        signal_names: str = "",
        tags: str = "",
        ordered: str = "",
        enabled: str = "",
        dynamic_severity: str = "",
    ) -> str:
        """[WRITE] Update a custom insight configuration. Requires confirmation.

        Fetches the current configuration and merges your changes. Only
        provided parameters are changed.

        Args:
            instance: Name of the registered Sumo Logic instance.
            custom_insight_id: The custom insight's ID.
            name: New name. Leave empty to keep current.
            description: New description. Leave empty to keep current.
            severity: New severity ("LOW", "MEDIUM", "HIGH", "CRITICAL"). Leave empty to keep current.
            rule_ids: Rule IDs — JSON array or comma-separated. Replaces the
                      current list. Leave empty to keep current.
            signal_names: JSON array of signal name patterns. Replaces the current list.
                          Leave empty to keep current.
            tags: JSON array of tag strings. Replaces the current list.
                  Leave empty to keep current.
            ordered: "true" or "false". Leave empty to keep current.
            enabled: "true" or "false". Leave empty to keep current.
            dynamic_severity: JSON array of severity overrides. Leave empty to keep current.
        """
        logger.info("update_custom_insight: instance=%s, id=%s", instance, custom_insight_id)
        safe_id(custom_insight_id, "custom_insight_id")
        if severity:
            sev_err = _severity_error(severity)
            if sev_err:
                return format_response(status="error", message=sev_err)
        current = await request_json(
            instance, "GET",
            f"/sec/v1/custom-insights/{custom_insight_id}",
        )
        ci = current.get("data", current)

        fields: dict[str, Any] = {
            "name": ci["name"],
            "description": ci["description"],
            "severity": ci["severity"],
            "ordered": ci["ordered"],
            "enabled": ci["enabled"],
            "tags": ci.get("tags", []),
        }
        if ci.get("ruleIds"):
            fields["ruleIds"] = ci["ruleIds"]
        if ci.get("signalNames"):
            fields["signalNames"] = ci["signalNames"]
        if ci.get("dynamicSeverity"):
            fields["dynamicSeverity"] = ci["dynamicSeverity"]

        if name:
            fields["name"] = name
        if description:
            fields["description"] = description
        if severity:
            fields["severity"] = severity.upper()
        if rule_ids:
            fields["ruleIds"] = parse_id_list(rule_ids)
        if signal_names:
            fields["signalNames"] = json.loads(signal_names)
        if tags:
            fields["tags"] = json.loads(tags)
        ordered_arg = parse_bool_arg(ordered, "ordered")
        enabled_arg = parse_bool_arg(enabled, "enabled")
        if ordered_arg is not None:
            fields["ordered"] = ordered_arg
        if enabled_arg is not None:
            fields["enabled"] = enabled_arg
        if dynamic_severity:
            fields["dynamicSeverity"] = json.loads(dynamic_severity)

        resp = await request(
            instance, "PUT",
            f"/sec/v1/custom-insights/{custom_insight_id}",
            json={"fields": fields},
        )
        ensure_success(resp)
        data = resp.json().get("data", resp.json())
        logger.info("Custom insight %s updated", custom_insight_id)
        return format_response(
            data=data,
            message=f"Custom insight '{data.get('name', custom_insight_id)}' updated.",
        )

    # --- Signals ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_signals(
        instance: str,
        q: str = "",
        from_time: str = "",
        to_time: str = "",
        max_results: int = 100,
    ) -> str:
        """[READ] List CSE signals with optional query and time range filters.

        Args:
            instance: Name of the registered Sumo Logic instance.
            q: Sumo CSE search DSL. Plain string values must be quoted:
               `ruleId:"MATCH-S00150"`, `entity.username:"alice"`. Bare
               numbers/booleans and operator forms pass through unquoted:
               `severity:>5`, `suppressed:false`. Prefix a clause with `-`
               to negate it: `-ruleId:"MATCH-S00150"`. Clauses are whitespace-
               separated (the tool normalizes field casing and quoting before
               sending). Optional.
            from_time: Only return signals created after this time. Relative ("-7d",
                       "-24h") or ISO 8601. Optional.
            to_time: Only return signals created before this time. Optional.
            max_results: Max signals to return after time filtering. Default 100.
        """
        api_q, client_filters = _parse_q_clauses(q)
        params = _build_query_string({"q": api_q})
        path = f"/sec/v1/signals?{params}" if params else "/sec/v1/signals"
        needs_client_filter = bool(from_time or to_time or client_filters)
        fetch_limit = max(max_results * 5, 500) if needs_client_filter else max_results
        result = await paginate_cse(instance, path, max_items=fetch_limit)
        signals = result.items

        # Apply client-side q filters
        if client_filters:
            signals = _filter_by_q(signals, client_filters)

        # Apply time range filter client-side
        if from_time or to_time:
            pre_filter = len(signals)
            signals = _filter_by_time(signals, from_time, to_time)
            logger.info(
                "list_signals: time filter %s..%s reduced %d → %d signals",
                from_time or "*", to_time or "*", pre_filter, len(signals),
            )

        # Enforce max_results after client-side filtering
        matched = len(signals)
        if matched > max_results:
            signals = signals[:max_results]

        extra: dict[str, Any] = {}
        if from_time or to_time:
            extra["time_filter"] = {
                "from": from_time or "(none)",
                "to": to_time or "(none)",
                "matched": matched,
                "returned": len(signals),
            }
        if matched > max_results:
            extra["truncated_to_max_results"] = True
        if result.truncated and (from_time or to_time):
            extra["warning"] = (
                f"The raw fetch hit its limit ({fetch_limit} signals, newest-first) "
                f"before the time filter was applied. The requested window may extend "
                f"beyond the fetch horizon, so few/zero matches can be a fetch-depth "
                f"artifact rather than a true absence. Raise max_results or narrow "
                f"the time range."
            )
        return store_and_profile(signals, f"signals:{instance}", truncated=result.truncated, extra=extra or None)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_signal(instance: str, signal_id: str) -> str:
        """[READ] Get signal details by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            signal_id: The signal's ID.
        """
        safe_id(signal_id, "signal_id")
        data = await request_json(instance, "GET", f"/sec/v1/signals/{signal_id}")
        signal = data.get("data", data)
        return format_response(data=signal)
    # --- Record Counts ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_record_counts(
        instance: str,
        start_timestamp: str,
        bucket_duration: int = 3600,
        end_timestamp: str = "",
        timezone: str = "UTC",
    ) -> str:
        """[READ] Get time-bucketed record ingestion counts.

        Args:
            instance: Name of the registered Sumo Logic instance.
            start_timestamp: Start time in ISO 8601 format (e.g. "2024-01-01T00:00:00Z").
            bucket_duration: Bucket size in seconds. Default 3600 (1 hour).
            end_timestamp: End time in ISO 8601 format. Optional, defaults to now.
            timezone: Timezone for bucketing. Default UTC.
        """
        params = _build_query_string({
            "startTimestamp": start_timestamp,
            "bucketDuration": bucket_duration,
            "endTimestamp": end_timestamp,
            "timezone": timezone,
        })
        data = await request_json(instance, "GET", f"/sec/v1/records/counts?{params}")
        return format_response(data=data.get("data", data))
