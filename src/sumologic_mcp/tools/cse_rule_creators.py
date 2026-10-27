"""CSE Rule creation tools.

Six create_* tools split out from cse_rules.py for module-size hygiene.
Helpers (_parse_window_size, _to_window_enum, _parse_json_param) live in
cse_rules.py and are imported below.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request
from ..util import format_response, tool_safe, write_tool
from ..multi import multi_instance
from ..approval import confirm_with_user
from .cse_rules import _parse_window_size, _to_window_enum, _parse_json_param

logger = logging.getLogger(__name__)


async def _post_rule(
    instance: str,
    rule_type_path: str,
    fields: dict[str, Any],
    *,
    label: str,
    name: str,
    tool_name: str,
) -> str:
    """POST a rule-creation payload and return a formatted response.

    Raises RuntimeError (via ``ensure_success``, preserving the API error
    body) on 4xx/5xx instead of returning an error-shaped string: under
    ``@multi_instance`` a returned string parses cleanly and would be
    counted as a per-instance success. Single-instance calls still get a
    clean error envelope via the ``@tool_safe`` wrapper.
    """
    resp = await request(
        instance, "POST", f"/sec/v1/rules/{rule_type_path}",
        json={"fields": fields},
    )
    if resp.status_code >= 400:
        logger.error("%s HTTP %s: %s", tool_name, resp.status_code, resp.text)
    ensure_success(resp)
    data = resp.json()
    rule_data = data.get("data", data)
    rule_id = rule_data.get("id", "unknown")
    logger.info("%s %r created (id=%s) on %s", label, name, rule_id, instance)
    return format_response(
        data=rule_data,
        message=f"{label} '{name}' created (id={rule_id}).",
    )


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_match_rule(
        instance: str,
        name: str,
        expression: str,
        score: int,
        description: str = "",
        stream: str = "record",
        entity_selectors: str = "[]",
        summary_expression: str = "",
        tags: str = "[]",
        enabled: bool = True,
        category: str = "",
        suppression_window_size: int | None = None,
    ) -> str:
        """[WRITE] Create a CSE match rule. Requires confirmation before execution.

        Match rules generate a signal whenever a record matches the expression.
        The signal severity is set by the score parameter (0-10).

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the rule (also used as the signal name).
            expression: The match expression
                (e.g. 'metadata_vendor = "CheckPoint" AND threat_category = "dlp"').
            score: Signal severity score (0-10).
            description: Signal description template. Optional.
            stream: Data stream to match against. Default "record".
            entity_selectors: JSON array of entity selectors
                (e.g. '[{"expression": "user_username", "entityType": "_username"}]').
                Default "[]".
            summary_expression: Template for signal summary
                (e.g. 'DLP detected for {{user_username}}'). Optional.
            tags: JSON array of tag strings. Default "[]".
            enabled: Whether the rule is enabled. Default True.
            category: Rule category (e.g. "Unknown/Other"). Optional.
            suppression_window_size: Suppression window in milliseconds. Optional.
        """
        logger.info("create_match_rule: instance=%s, name=%r", instance, name)
        try:
            parsed_selectors = json.loads(entity_selectors.strip() or "[]")
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in entity_selectors: {e}")
        try:
            parsed_tags = json.loads(tags.strip() or "[]")
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in tags: {e}")

        fields: dict[str, Any] = {
            "name": name,
            "expression": expression,
            "score": score,
            "description": description,
            "stream": stream,
            "enabled": enabled,
            "entitySelectors": parsed_selectors,
            "tags": parsed_tags,
        }
        if summary_expression:
            fields["summaryExpression"] = summary_expression
        if category:
            fields["category"] = category
        if suppression_window_size is not None:
            fields["suppressionWindowSize"] = suppression_window_size

        return await _post_rule(
            instance, "match", fields,
            label="Match rule", name=name, tool_name="create_match_rule",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_threshold_rule(
        instance: str,
        name: str,
        expression: str,
        limit: int,
        window_size: str,
        group_by_fields: str,
        score: int = 0,
        score_mapping: str = "",
        description: str = "",
        summary_expression: str = "",
        stream: str = "record",
        entity_selectors: str = "[]",
        tags: str = "[]",
        enabled: bool = True,
        category: str = "",
        count_distinct: bool = False,
        count_field: str = "",
        suppression_window_size: int | None = None,
    ) -> str:
        """[WRITE] Create a CSE threshold rule. Requires confirmation before execution.

        Threshold rules fire when the number of records matching the expression
        within a time window meets or exceeds the limit. Records are grouped by
        the specified fields so each unique combination is counted independently.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Rule name (also used as signal name).
            expression: Match expression for records to count.
            limit: Number of matching records required to trigger (e.g. 5).
            window_size: Time window — e.g. "30m", "1h", "24h", or milliseconds.
            group_by_fields: Comma-separated fields to group counts by
                (e.g. "user_username" or "user_username,srcDevice_ip").
            score: Signal severity (0-10). Used when score_mapping is empty.
            score_mapping: JSON object for severity mapping. Overrides score
                if provided. Types: constant '{"type": "constant", "default": 3}'
                or fieldValue '{"type": "fieldValue", "field": "severity",
                "default": 3, "mapping": [{"from": "Critical", "to": 10}]}'.
            description: Signal description template. Optional.
            summary_expression: Signal summary template. Optional.
            stream: Data stream. Default "record".
            entity_selectors: JSON array (e.g. '[{"expression": "user_username", "entityType": "_username"}]'). Default "[]".
            tags: JSON array of tag strings. Default "[]".
            enabled: Whether the rule is enabled. Default True.
            category: Rule category. Optional.
            count_distinct: If True, count only distinct values of count_field.
            count_field: Field for distinct counting (required if count_distinct=True).
            suppression_window_size: Suppression window in milliseconds. Optional.
        """
        logger.info("create_threshold_rule: instance=%s, name=%r", instance, name)
        window_enum, window_custom_ms = _to_window_enum(window_size)
        parsed_selectors = _parse_json_param(entity_selectors, "entity_selectors", [])
        parsed_tags = _parse_json_param(tags, "tags", [])
        group_fields = [f.strip() for f in group_by_fields.split(",") if f.strip()]

        # The threshold POST requires description, countDistinct, and version,
        # takes windowSize as the RuleWindowSizeEnum, and rejects
        # windowSizeName as an unknown field (live-verified 2026-07-16 —
        # GET returns the reverse shape, raw ms + enum label, which is where
        # the original raw-ms payload came from).
        fields: dict[str, Any] = {
            "name": name,
            "expression": expression,
            "limit": limit,
            "windowSize": window_enum,
            "groupByFields": group_fields,
            "stream": stream,
            "enabled": enabled,
            "entitySelectors": parsed_selectors,
            "tags": parsed_tags,
            "description": description,
            "countDistinct": count_distinct,
            "version": 1,
        }
        if window_custom_ms is not None:
            fields["windowSizeMilliseconds"] = window_custom_ms
        if score_mapping:
            fields["scoreMapping"] = _parse_json_param(score_mapping, "score_mapping")
        else:
            fields["score"] = score
        if summary_expression:
            fields["summaryExpression"] = summary_expression
        if category:
            fields["category"] = category
        if count_distinct and count_field:
            fields["countField"] = count_field
        if suppression_window_size is not None:
            fields["suppressionWindowSize"] = suppression_window_size

        return await _post_rule(
            instance, "threshold", fields,
            label="Threshold rule", name=name, tool_name="create_threshold_rule",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_chain_rule(
        instance: str,
        name: str,
        expressions_and_limits: str,
        group_by_fields: str,
        window_size: str,
        score: int,
        ordered: bool = False,
        description: str = "",
        summary_expression: str = "",
        stream: str = "record",
        entity_selectors: str = "[]",
        tags: str = "[]",
        enabled: bool = True,
        category: str = "",
        suppression_window_size: int | None = None,
    ) -> str:
        """[WRITE] Create a CSE chain rule. Requires confirmation before execution.

        Chain rules fire when multiple distinct expressions each match a minimum
        number of records within a time window, optionally in a specified order.
        Use for multi-stage attack detection (e.g. recon then exploit).

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Rule name.
            expressions_and_limits: JSON array of expression objects. Each must have
                "expression" (string), "limit" (int, min matches). Example:
                '[{"expression": "normalizedAction = \\'logon\\' AND success = false", "limit": 10},
                  {"expression": "normalizedAction = \\'logon\\' AND success = true", "limit": 1}]'.
            group_by_fields: Comma-separated fields to group by (e.g. "user_username").
            window_size: Time window — e.g. "1h", "24h", or milliseconds.
            score: Signal severity (0-10).
            ordered: If True, expressions must match in the order given. Default False.
            description: Signal description. Optional.
            summary_expression: Signal summary template. Optional.
            stream: Data stream. Default "record".
            entity_selectors: JSON array (e.g. '[{"expression": "user_username", "entityType": "_username"}]'). Default "[]".
            tags: JSON array of tag strings. Default "[]".
            enabled: Whether the rule is enabled. Default True.
            category: Rule category. Optional.
            suppression_window_size: Suppression window in milliseconds. Optional.
        """
        logger.info("create_chain_rule: instance=%s, name=%r", instance, name)
        window_enum, window_custom_ms = _to_window_enum(window_size)
        parsed_exprs = _parse_json_param(expressions_and_limits, "expressions_and_limits")
        parsed_selectors = _parse_json_param(entity_selectors, "entity_selectors", [])
        parsed_tags = _parse_json_param(tags, "tags", [])
        group_fields = [f.strip() for f in group_by_fields.split(",") if f.strip()]

        fields: dict[str, Any] = {
            "name": name,
            "expressionsAndLimits": parsed_exprs,
            "groupByFields": group_fields,
            "windowSize": window_enum,
            "ordered": ordered,
            "score": score,
            "stream": stream,
            "enabled": enabled,
            "entitySelectors": parsed_selectors,
            "tags": parsed_tags,
        }
        if window_custom_ms is not None:
            fields["windowSizeMilliseconds"] = window_custom_ms
        if description:
            fields["description"] = description
        if summary_expression:
            fields["summaryExpression"] = summary_expression
        if category:
            fields["category"] = category
        if suppression_window_size is not None:
            fields["suppressionWindowSize"] = suppression_window_size

        return await _post_rule(
            instance, "chain", fields,
            label="Chain rule", name=name, tool_name="create_chain_rule",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_aggregation_rule(
        instance: str,
        name: str,
        match_expression: str,
        aggregation_functions: str,
        trigger_expression: str,
        group_by_fields: str,
        window_size: str,
        score_mapping: str,
        description_expression: str = "",
        name_expression: str = "",
        summary_expression: str = "",
        stream: str = "record",
        entity_selectors: str = "[]",
        tags: str = "[]",
        enabled: bool = True,
        category: str = "",
        suppression_window_size: int | None = None,
    ) -> str:
        """[WRITE] Create a CSE aggregation rule. Requires confirmation before execution.

        Aggregation rules compute aggregate values (count, sum, avg, etc.) over
        records in a time window and fire when a trigger expression evaluates to
        true. Use for ratio-based or statistical detections.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Rule name.
            match_expression: Filter expression scoping which records to aggregate
                (e.g. '!isNull(http_response_statusCode)').
            aggregation_functions: JSON array of aggregation function objects. Each
                has "name" (reference label), "function" (avg|count|count_distinct|
                first|last|max|min|sum), and "arguments" (array of field names).
                Example: '[{"name": "failures", "function": "count", "arguments": ["*"]}]'.
            trigger_expression: Boolean expression using aggregation names that
                determines when to fire (e.g. 'failures > 100').
            group_by_fields: Comma-separated fields to group by.
            window_size: Aggregation window — e.g. "15m", "1h", or milliseconds.
            score_mapping: JSON object for severity mapping. Types:
                constant: '{"type": "constant", "default": 5}'.
                fieldValue (dynamic): '{"type": "fieldValue", "field":
                "severity", "default": 3, "mapping": [{"from": "Critical",
                "to": 10}, {"from": "High", "to": 8}]}'.
            description_expression: Signal description template with {{variables}}. Optional.
            name_expression: Signal name template with {{variables}}. Optional.
            summary_expression: Signal summary template. Optional.
            stream: Data stream. Default "record".
            entity_selectors: JSON array (e.g. '[{"expression": "user_username", "entityType": "_username"}]'). Default "[]".
            tags: JSON array of tag strings. Default "[]".
            enabled: Whether the rule is enabled. Default True.
            category: Rule category. Optional.
            suppression_window_size: Suppression window in milliseconds. Optional.
        """
        logger.info("create_aggregation_rule: instance=%s, name=%r", instance, name)
        window_enum, window_ms = _to_window_enum(window_size)
        parsed_agg = _parse_json_param(aggregation_functions, "aggregation_functions")
        parsed_score = _parse_json_param(score_mapping, "score_mapping")
        parsed_selectors = _parse_json_param(entity_selectors, "entity_selectors", [])
        parsed_tags = _parse_json_param(tags, "tags", [])
        group_fields = [f.strip() for f in group_by_fields.split(",") if f.strip()]

        fields: dict[str, Any] = {
            "name": name,
            "matchExpression": match_expression,
            "aggregationFunctions": parsed_agg,
            "triggerExpression": trigger_expression,
            "groupByFields": group_fields,
            "groupByAsset": False,
            "windowSize": window_enum,
            "scoreMapping": parsed_score,
            "descriptionExpression": description_expression or name,
            "nameExpression": name_expression or name,
            "stream": stream,
            "enabled": enabled,
            "entitySelectors": parsed_selectors,
            "tags": parsed_tags,
        }
        if window_ms:
            fields["windowSizeMilliseconds"] = window_ms
        if summary_expression:
            fields["summaryExpression"] = summary_expression
        if category:
            fields["category"] = category
        if suppression_window_size is not None:
            fields["suppressionWindowSize"] = suppression_window_size

        return await _post_rule(
            instance, "aggregation", fields,
            label="Aggregation rule", name=name, tool_name="create_aggregation_rule",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_first_seen_rule(
        instance: str,
        name: str,
        filter_expression: str,
        value_fields: str,
        group_by_fields: str,
        baseline_window_size: str,
        retention_window_size: str,
        score: int,
        baseline_type: str = "PER_ENTITY",
        description_expression: str = "",
        name_expression: str = "",
        summary_expression: str = "",
        entity_selectors: str = "[]",
        tags: str = "[]",
        enabled: bool = True,
        category: str = "",
    ) -> str:
        """[WRITE] Create a CSE first-seen rule. Requires confirmation before execution.

        First-seen rules fire when a value appears that has never been observed
        during the baseline period. Use for detecting new countries, new IPs,
        new processes, etc.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Rule name.
            filter_expression: Scopes which records are evaluated
                (e.g. "objectType = 'Authentication' AND success = true").
            value_fields: Comma-separated field names whose new values trigger a
                signal (e.g. "srcDevice_ip_countryCode" or
                "srcDevice_ip,srcDevice_ip_countryCode").
            group_by_fields: Comma-separated fields defining the entity context
                (e.g. "user_username" for per-user baselines).
            baseline_window_size: Lookback period — e.g. "30d", "90d", or milliseconds.
            retention_window_size: How long values stay in the baseline — e.g. "90d".
            score: Signal severity (0-10).
            baseline_type: "PER_ENTITY" (per-group baseline) or "GLOBAL". Default PER_ENTITY.
            description_expression: Signal description template. Optional.
            name_expression: Signal name template. Optional.
            summary_expression: Signal summary template. Optional.
            entity_selectors: JSON array (e.g. '[{"expression": "user_username", "entityType": "_username"}]'). Default "[]".
            tags: JSON array of tag strings. Default "[]".
            enabled: Whether the rule is enabled. Default True.
            category: Rule category. Optional.
        """
        logger.info("create_first_seen_rule: instance=%s, name=%r", instance, name)
        baseline_ms, _ = _parse_window_size(baseline_window_size)
        retention_ms, _ = _parse_window_size(retention_window_size)
        parsed_selectors = _parse_json_param(entity_selectors, "entity_selectors", [])
        parsed_tags = _parse_json_param(tags, "tags", [])
        group_fields = [f.strip() for f in group_by_fields.split(",") if f.strip()]
        val_fields = [f.strip() for f in value_fields.split(",") if f.strip()]

        fields: dict[str, Any] = {
            "name": name,
            "filterExpression": filter_expression,
            "valueFields": val_fields,
            "groupByFields": group_fields,
            "baselineWindowSize": str(baseline_ms),
            "retentionWindowSize": str(retention_ms),
            "baselineType": baseline_type,
            "score": score,
            "enabled": enabled,
            "entitySelectors": parsed_selectors,
            "tags": parsed_tags,
        }
        if description_expression:
            fields["descriptionExpression"] = description_expression
        if name_expression:
            fields["nameExpression"] = name_expression
        if summary_expression:
            fields["summaryExpression"] = summary_expression
        if category:
            fields["category"] = category

        return await _post_rule(
            instance, "first-seen", fields,
            label="First-seen rule", name=name, tool_name="create_first_seen_rule",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_outlier_rule(
        instance: str,
        name: str,
        match_expression: str,
        aggregation_functions: str,
        group_by_fields: str,
        window_size: str,
        baseline_window_size: str,
        retention_window_size: str,
        deviation_threshold: int,
        floor_value: int,
        score: int,
        description_expression: str = "",
        name_expression: str = "",
        summary_expression: str = "",
        entity_selectors: str = "[]",
        tags: str = "[]",
        enabled: bool = True,
        category: str = "",
    ) -> str:
        """[WRITE] Create a CSE outlier rule. Requires confirmation before execution.

        Outlier rules build a per-entity statistical baseline over a historical
        window and fire when the current observation deviates beyond a threshold.
        Use for detecting abnormal volumes (e.g. unusual API call counts).

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Rule name.
            match_expression: Filter expression scoping which records to evaluate.
            aggregation_functions: JSON array of aggregation function objects.
                Example: '[{"name": "count", "function": "count", "arguments": ["*"]}]'.
            group_by_fields: Comma-separated entity fields for per-entity baselines.
            window_size: Current observation window — e.g. "1h", "24h".
            baseline_window_size: Historical baseline period — e.g. "30d".
            retention_window_size: How long to retain baseline data — e.g. "90d".
            deviation_threshold: Standard deviations above mean to trigger (2-5 typical).
            floor_value: Minimum absolute count before outlier detection applies.
                Prevents false positives on near-zero baselines.
            score: Signal severity (0-10).
            description_expression: Signal description template. Optional.
            name_expression: Signal name template. Optional.
            summary_expression: Signal summary template. Optional.
            entity_selectors: JSON array (e.g. '[{"expression": "user_username", "entityType": "_username"}]'). Default "[]".
            tags: JSON array of tag strings. Default "[]".
            enabled: Whether the rule is enabled. Default True.
            category: Rule category. Optional.
        """
        logger.info("create_outlier_rule: instance=%s, name=%r", instance, name)
        window_enum, window_custom_ms = _to_window_enum(window_size)
        baseline_ms, _ = _parse_window_size(baseline_window_size)
        retention_ms, _ = _parse_window_size(retention_window_size)
        parsed_agg = _parse_json_param(aggregation_functions, "aggregation_functions")
        parsed_selectors = _parse_json_param(entity_selectors, "entity_selectors", [])
        parsed_tags = _parse_json_param(tags, "tags", [])
        group_fields = [f.strip() for f in group_by_fields.split(",") if f.strip()]

        fields: dict[str, Any] = {
            "name": name,
            "matchExpression": match_expression,
            "aggregationFunctions": parsed_agg,
            "groupByFields": group_fields,
            "windowSize": window_enum,
            "baselineWindowSize": str(baseline_ms),
            "retentionWindowSize": str(retention_ms),
            "deviationThreshold": deviation_threshold,
            "floorValue": floor_value,
            "score": score,
            "enabled": enabled,
            "entitySelectors": parsed_selectors,
            "tags": parsed_tags,
        }
        if description_expression:
            fields["descriptionExpression"] = description_expression
        if name_expression:
            fields["nameExpression"] = name_expression
        if summary_expression:
            fields["summaryExpression"] = summary_expression
        if window_custom_ms:
            fields["windowSizeMilliseconds"] = window_custom_ms
        if category:
            fields["category"] = category

        return await _post_rule(
            instance, "outlier", fields,
            label="Outlier rule", name=name, tool_name="create_outlier_rule",
        )

