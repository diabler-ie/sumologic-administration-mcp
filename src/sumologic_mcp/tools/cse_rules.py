"""CSE Rule tools."""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_cse
from ..cache import store_paginated
from ..util import format_response, safe_id, tool_safe, write_tool
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, identity_drift_error,
)
from .cse_common import _API_SAFE_Q_FIELDS_RULES, _build_query_string, _normalize_q_filter

logger = logging.getLogger(__name__)

# Map ruleType values from the API to URL path segments.  Keys are collapsed
# forms — lower-cased with spaces/underscores/hyphens stripped — so that API
# labels like "templated match", "first seen", "first_seen", and "first-seen"
# all resolve without enumerating every separator variant.  Look up via
# _rule_type_to_path(), never directly.
_RULE_TYPE_TO_PATH = {
    "match": "match",
    "threshold": "threshold",
    "templated": "templated",
    "templatedmatch": "templated",
    "chain": "chain",
    "aggregation": "aggregation",
    "firstseen": "first-seen",
    "outlier": "outlier",
}


def _rule_type_to_path(rule_type: str) -> str | None:
    """Resolve an API ruleType label to its URL path segment.

    Normalizes the incoming label by lower-casing and stripping spaces,
    underscores, and hyphens before lookup, so "first seen", "FIRST_SEEN",
    "first-seen", and "templated match" all map correctly.
    Returns None for unknown rule types.
    """
    key = rule_type.lower().replace(" ", "").replace("_", "").replace("-", "")
    return _RULE_TYPE_TO_PATH.get(key)

# Overridable fields per rule type, derived from the CSE OpenAPI spec.
# The override endpoint only accepts these — the API returns 400 for anything
# else (notably: expression, matchExpression, triggerExpression, etc.).
_COMMON_OVERRIDE_FIELDS = {
    "tuningExpressionIds", "isPrototype", "entitySelectors",
    "name", "ruleDescription", "summaryExpression",
    "suppressionWindowSize", "tags",
}
_OVERRIDE_FIELDS_BY_TYPE: dict[str, set[str]] = {
    "match": _COMMON_OVERRIDE_FIELDS,
    "templated": _COMMON_OVERRIDE_FIELDS | {
        "descriptionExpression", "nameExpression", "scoreMapping",
    },
    "threshold": _COMMON_OVERRIDE_FIELDS | {
        "description", "groupByFields", "limit", "score",
        "windowSize", "windowSizeMilliseconds",
    },
    "chain": _COMMON_OVERRIDE_FIELDS | {
        "description", "groupByFields", "score",
        "windowSize", "windowSizeMilliseconds", "limits",
    },
    "aggregation": _COMMON_OVERRIDE_FIELDS | {
        "descriptionExpression", "groupByFields", "nameExpression",
        "scoreMapping", "windowSize", "windowSizeMilliseconds",
    },
    "first-seen": _COMMON_OVERRIDE_FIELDS | {
        "baselineWindowSize", "descriptionExpression", "groupByFields",
        "nameExpression", "retentionWindowSize", "score",
    },
    "outlier": _COMMON_OVERRIDE_FIELDS | {
        "nameExpression", "floorValue", "groupByFields",
        "descriptionExpression", "baselineWindowSize", "deviationThreshold",
        "retentionWindowSize", "score", "windowSize", "windowSizeMilliseconds",
    },
}

# ---------------------------------------------------------------------------
# Helpers shared across rule-creation tools
# ---------------------------------------------------------------------------

_WINDOW_SUFFIXES: dict[str, tuple[int, str]] = {
    "s": (1_000, "Second"),
    "m": (60_000, "Minute"),
    "h": (3_600_000, "Hour"),
    "d": (86_400_000, "Day"),
}


def _parse_window_size(raw: str) -> tuple[int, str]:
    """Parse window size to *(milliseconds, display_name)*.

    Accepts ``"15m"``, ``"1h"``, ``"24h"``, ``"7d"``, or raw milliseconds.
    """
    raw = raw.strip()
    # Try raw milliseconds first
    try:
        ms = int(raw)
        for divisor, unit in [
            (86_400_000, "Day"),
            (3_600_000, "Hour"),
            (60_000, "Minute"),
            (1_000, "Second"),
        ]:
            if ms >= divisor and ms % divisor == 0:
                n = ms // divisor
                return (ms, f"{n} {unit}{'s' if n != 1 else ''}")
        return (ms, f"{ms}ms")
    except ValueError:
        pass

    suffix = raw[-1].lower()
    if suffix not in _WINDOW_SUFFIXES:
        raise ValueError(
            f"Invalid window_size '{raw}'. Use '15m', '1h', '24h', '7d', or milliseconds."
        )
    multiplier, unit = _WINDOW_SUFFIXES[suffix]
    n = int(raw[:-1])
    return (n * multiplier, f"{n} {unit}{'s' if n != 1 else ''}")


# RuleWindowSizeEnum values from the CSE API, paired with their durations.
# Anything outside this set requires windowSize="CUSTOM" + windowSizeMilliseconds.
_WINDOW_ENUM_DURATIONS_MS: dict[str, int] = {
    "T05M": 300_000,
    "T10M": 600_000,
    "T30M": 1_800_000,
    "T60M": 3_600_000,
    "T12H": 43_200_000,
    "T24H": 86_400_000,
    "T05D": 432_000_000,
}

# Human-readable shortcuts → enum value. Used when accepting user input.
_WINDOW_ENUM_MAP: dict[str, str] = {
    "5m": "T05M",
    "10m": "T10M",
    "30m": "T30M",
    "1h": "T60M",
    "12h": "T12H",
    "24h": "T24H",
    "1d": "T24H",
    "5d": "T05D",
}

_VALID_ENUMS = set(_WINDOW_ENUM_DURATIONS_MS.keys())

# Reverse map: ms duration → enum. Used when normalizing GET responses for PUT.
_MS_TO_WINDOW_ENUM: dict[int, str] = {ms: enum for enum, ms in _WINDOW_ENUM_DURATIONS_MS.items()}


def _normalize_rule_for_put(rule: dict) -> dict:
    """Convert GET response shapes to PUT request shapes.

    The CSE rule GET and PUT endpoints disagree on field shapes for at least
    one field. Add additional normalizations here as new shape mismatches
    surface — this is the obvious extension point.

    Currently handles:
      - windowSize: GET returns int (ms), PUT expects enum string ("T60M").
        Falls back to "CUSTOM" + windowSizeMilliseconds for non-standard
        durations.
    """
    out = dict(rule)
    ws = out.get("windowSize")
    if isinstance(ws, (int, float)):
        ms = int(ws)
        if ms in _MS_TO_WINDOW_ENUM:
            out["windowSize"] = _MS_TO_WINDOW_ENUM[ms]
        else:
            out["windowSize"] = "CUSTOM"
            out["windowSizeMilliseconds"] = str(ms)
    return out


def _to_window_enum(raw: str) -> tuple[str, str | None]:
    """Convert human-readable window size to ``RuleWindowSizeEnum``.

    Returns ``(enum_value, milliseconds_str | None)``.  When the requested
    duration maps to a known enum, *milliseconds_str* is ``None``.  For
    non-standard durations, returns ``("CUSTOM", "<ms>")``.
    """
    raw = raw.strip()
    if raw.upper() in _VALID_ENUMS:
        return (raw.upper(), None)
    key = raw.lower()
    if key in _WINDOW_ENUM_MAP:
        return (_WINDOW_ENUM_MAP[key], None)
    # Fall back to CUSTOM + milliseconds
    try:
        ms, _ = _parse_window_size(raw)
        return ("CUSTOM", str(ms))
    except ValueError:
        raise ValueError(
            f"Invalid window_size '{raw}'. "
            f"Known shortcuts: {', '.join(sorted(_WINDOW_ENUM_MAP.keys()))}. "
            "Or pass any duration like '2h', '15m', etc. for CUSTOM mode."
        )


def _parse_json_param(raw: str, param_name: str, default: Any = None) -> Any:
    """Parse a JSON string parameter, returning *default* when empty."""
    raw = raw.strip() if raw else ""
    if not raw:
        return default if default is not None else []
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in {param_name}: {e}")


def _builtin_rule_error(rule: dict[str, Any], rule_id: str) -> str | None:
    """Return an error message if `rule` is a built-in (ruleSource "sumo"), else None.

    PUT /sec/v1/rules/{type}/{id} refuses built-in rules with a bare 400 —
    even a byte-identical full payload — and the response never says why
    (api_gotchas.md § Built-In CSE Rules). Checked client-side so the caller
    is pointed at the endpoints that do work.
    """
    if (rule.get("ruleSource") or "").lower() != "sumo":
        return None
    return (
        f"Rule {rule_id} ({rule.get('name', '')!r}) is a built-in Sumo rule "
        f"(ruleSource=\"sumo\"). The standard update endpoint rejects built-in "
        f"rules with an unexplained 400 — nothing was written. Use "
        f"override_rule to change score/name/description/tags/entitySelectors/"
        f"summaryExpression/suppressionWindowSize/etc., or "
        f"toggle_rule_enabled to enable/disable it."
    )


async def _fetch_rule_name(instance_name: str, rule_id: str) -> str:
    """GET a rule and return its name. Raises on HTTP/auth failure."""
    data = await request_json(instance_name, "GET", f"/sec/v1/rules/{rule_id}")
    return (data.get("data", data)).get("name", "")


async def _verify_rule_identity(
    instance_name: str, rule_id: str, expected_name: str, tool_name: str,
) -> None:
    """Raise if *rule_id* no longer resolves to the rule the card named.

    Rule IDs are auto-assigned per instance and NOT portable, and approval
    is human-paced; immediately before each mutation the rule is re-fetched
    and its name compared against the label captured for this target when
    the card was built.
    """
    actual_name = await _fetch_rule_name(instance_name, rule_id)
    if actual_name != expected_name:
        raise identity_drift_error(
            instance_name, f"rule {rule_id}", actual_name, expected_name, tool_name,
        )


def register_tools(mcp: FastMCP) -> None:

    # --- Rules ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_rules(
        instance: str,
        q: str = "",
        sort: str = "NAME",
        sort_dir: str = "ASC",
        max_results: int = 10000,
    ) -> str:
        """[READ] List CSE detection rules.

        The q DSL is normalized before sending: field names are canonicalized to
        the casing the API expects (ruleType, ruleSource, signalCount24H, etc.)
        and plain string values are auto-quoted so hyphenated values like
        `MATCH-S00150` work. Numeric/boolean/range/operator values pass through
        unquoted so DSL operators (`>5`, `5..10`, `in(...)`) still work.

        Valid fields: category, created, createdBy, enabled, hasOverride, id,
        isPrototype, lastUpdated, lastUpdatedBy, name, ruleSource, ruleType,
        score, severity, signalCount07D, signalCount24H, status, stream, tag.
        Unknown field names are dropped with a warning rather than silently
        producing 0 results.

        Args:
            instance: Name of the registered Sumo Logic instance.
            q: Search DSL query. Examples: 'ruleSource:"user"',
                'name:"Brute Force" enabled:true', 'signalCount24H:>5',
                'severity:5..10', 'category:in("Threat Intelligence","Auth")'.
                Optional.
            sort: Sort field. One of CREATED, ENABLED, NAME, RULE_SOURCE, SCORE,
                  SIGNAL_COUNT_07D, SIGNAL_COUNT_24H, UPDATED. Default NAME.
            sort_dir: Sort direction, ASC or DESC. Default ASC.
            max_results: Max rules to return. Default 10000.
        """
        api_q, extra, error = _normalize_q_filter(q, _API_SAFE_Q_FIELDS_RULES)
        if error:
            return format_response(status="error", message=error)
        params = _build_query_string({
            "q": api_q,
            "sort": sort,
            "sortDir": sort_dir,
        })
        path = f"/sec/v1/rules?{params}" if params else "/sec/v1/rules"
        result = await paginate_cse(instance, path, max_items=max_results)
        return store_paginated(result, f"rules:{instance}", extra=extra)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def audit_cse_rules(
        instance: str,
        baseline_in_progress_max_age_days: int = 7,
    ) -> str:
        """[READ] Audit CSE rules for unhealthy state.

        Reports rules in any of the following conditions, which collectively
        cover the failure modes documented at
        https://www.sumologic.com/help/docs/cse/rules/rules-status/ plus the
        baselineStatus gap that doc does not address:

        1. **enabled=false** — manually disabled via UI/API, or auto-disabled
           by Sumo when the rule's status flips to "Failed" (system-limit
           overrun).  Sumo's recommended audit-event monitor catches this
           case in real time; this tool also reports it for fleet snapshots.
        2. **status.status != "ACTIVE"** — FAILED_AND_DISABLED, Degraded,
           Disabled, Pending Baseline, etc.  Per Sumo's doc the canonical
           label is "Failed" but the API exposes more specific values like
           FAILED_AND_DISABLED with a `statusMessage` describing the limit
           that was tripped (e.g. "The Rule generated more than 100000
           Signals in a 1 hour period").
        3. **Unhealthy baselineStatus** — first-seen / outlier rule whose
           per-entity baseline is in any non-COMPLETED state.  The rule
           remains enabled and status=ACTIVE, but it cannot evaluate against
           the baseline, so it either silently produces no signals or fires
           on every event.  NOT covered by Sumo's audit-event monitor — there
           is no audit event when baselineStatus changes.  Reported buckets:
              - `baseline_failed`: baselineStatus = FAILED
              - `baseline_too_many_records`: baselineStatus = TOO_MANY_RECORDS
              - `baseline_insufficient`: baselineStatus = INSUFFICIENT
              - `baseline_not_started`: baselineStatus = NOT_STARTED with
                baselineLastStarted older than 1 hour (transient on rebuild)
              - `baseline_stuck_in_progress`: baselineStatus = IN_PROGRESS
                with baselineLastStarted older than `baseline_in_progress_max_age_days`
                days (default 7).  Healthy first-seen rules typically
                COMPLETE within hours.
           Recovery for FAILED / TOO_MANY_RECORDS / INSUFFICIENT: disable
           and re-enable the rule (Sumo doc:
           https://www.sumologic.com/help/docs/cse/rules/write-first-seen-rule/).
           A baseline rebuild is then queued; expect ≥7 days of silence
           before the rule resumes generating signals.

        Recommended use: run on a recurring schedule (e.g., daily) via the
        /loop or /schedule skills.  Pair with the per-instance audit-event
        monitor created from Sumo's documented query (which catches the
        enabled-flag-flip case in real time).

        Args:
            instance: Name of the registered Sumo Logic instance.
            baseline_in_progress_max_age_days: Treat IN_PROGRESS baselines
                older than this many days as stuck.  Default 7.
        """
        from datetime import datetime, timezone, timedelta

        result = await paginate_cse(
            instance, "/sec/v1/rules", max_items=20000,
        )

        in_progress_cutoff = datetime.now(timezone.utc) - timedelta(days=baseline_in_progress_max_age_days)
        not_started_cutoff = datetime.now(timezone.utc) - timedelta(hours=1)

        def _parse_ts(ts: str) -> "datetime | None":
            if not ts:
                return None
            try:
                parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed
            except (ValueError, TypeError):
                return None

        disabled: list[dict[str, Any]] = []
        non_active: list[dict[str, Any]] = []
        baseline_failed: list[dict[str, Any]] = []
        baseline_too_many: list[dict[str, Any]] = []
        baseline_insufficient: list[dict[str, Any]] = []
        baseline_not_started: list[dict[str, Any]] = []
        baseline_stuck: list[dict[str, Any]] = []

        for item in result.items:
            if item.get("deleted"):
                continue
            rid = item.get("id", "")
            name = item.get("name", "")
            status_obj = item.get("status") or {}
            status_val = status_obj.get("status") if isinstance(status_obj, dict) else None
            baseline_status = item.get("baselineStatus")
            baseline_last_started = item.get("baselineLastStarted") or ""
            base_record = {
                "id": rid,
                "name": name,
                "ruleType": item.get("ruleType", ""),
                "ruleSource": item.get("ruleSource", ""),
                "enabled": item.get("enabled", False),
                "status": status_val,
                "statusMessage": status_obj.get("message") if isinstance(status_obj, dict) else None,
                "baselineStatus": baseline_status,
                "baselineLastStarted": baseline_last_started,
                "lastUpdated": item.get("lastUpdated", ""),
                "lastUpdatedBy": item.get("lastUpdatedBy", ""),
                "signalCount24h": item.get("signalCount24h", 0),
                "signalCount07d": item.get("signalCount07d", 0),
            }

            if not item.get("enabled", False):
                disabled.append(base_record)

            if status_val and status_val.upper() not in ("ACTIVE",):
                non_active.append(base_record)

            started = _parse_ts(baseline_last_started)
            if baseline_status == "FAILED":
                baseline_failed.append(base_record)
            elif baseline_status == "TOO_MANY_RECORDS":
                baseline_too_many.append(base_record)
            elif baseline_status == "INSUFFICIENT":
                baseline_insufficient.append(base_record)
            elif baseline_status == "NOT_STARTED":
                # Transient state immediately after a disable/enable cycle.
                # Only flag if it's been NOT_STARTED for >1 hour — otherwise
                # it's normal post-rebuild-trigger state.
                if started is None or started < not_started_cutoff:
                    baseline_not_started.append(base_record)
            elif baseline_status == "IN_PROGRESS":
                if started and started < in_progress_cutoff:
                    baseline_stuck.append(base_record)

        data: dict[str, Any] = {
            "total_rules": len(result.items),
            "disabled_count": len(disabled),
            "disabled": disabled,
            "non_active_status_count": len(non_active),
            "non_active_status": non_active,
            "baseline_failed_count": len(baseline_failed),
            "baseline_failed": baseline_failed,
            "baseline_too_many_records_count": len(baseline_too_many),
            "baseline_too_many_records": baseline_too_many,
            "baseline_insufficient_count": len(baseline_insufficient),
            "baseline_insufficient": baseline_insufficient,
            "baseline_not_started_count": len(baseline_not_started),
            "baseline_not_started": baseline_not_started,
            "baseline_stuck_in_progress_count": len(baseline_stuck),
            "baseline_stuck_in_progress": baseline_stuck,
            "baseline_age_threshold_days": baseline_in_progress_max_age_days,
        }
        if result.truncated:
            data["truncated"] = True
            data["warning"] = result.warning or (
                "The rule listing reached its limit. Audit counts cover fetched rules only."
            )
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_rule(instance: str, rule_id: str) -> str:
        """[READ] Get rule details by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            rule_id: The rule's ID.
        """
        safe_id(rule_id, "rule_id")
        data = await request_json(instance, "GET", f"/sec/v1/rules/{rule_id}")
        rule = data.get("data", data)
        return format_response(data=rule)

    @mcp.tool()
    @tool_safe
    @write_tool
    async def toggle_rule_enabled(
        instance: str,
        rule_id: str,
        enabled: bool,
        instances: str = "",
    ) -> str:
        """[WRITE] Enable or disable a rule. Requires Teams approval.

        Supports multi-instance: pass instances="all" or a comma-separated list.
        A single approval card is sent for the entire batch.

        IMPORTANT: Rule IDs are auto-assigned per instance and NOT portable
        across instances — the same ID can point to a different rule elsewhere.
        The rule's name is resolved on every target before the approval card
        is sent (so the approver sees what the ID names), a fan-out is
        refused when the ID names different rules across targets, and the
        name is re-verified immediately before each toggle; a rule that
        changed while the card sat waiting lands in the per-instance errors
        map.

        Args:
            instance: Name of the registered Sumo Logic instance.
            rule_id: The rule's ID.
            enabled: True to enable, False to disable.
            instances: Comma-separated instance names, or "all". When set,
                the toggle is applied across all listed instances after a
                single approval.
        """
        safe_id(rule_id, "rule_id")
        target_names = _resolve_targets(instance, instances)
        state = "enable" if enabled else "disable"

        # Identity capture on EVERY target before the card, single-instance
        # included: the approver sees which rule the ID names, a fan-out is
        # refused when the ID names different rules across targets, and the
        # apply-time re-check catches a rule that changed while the card
        # sat waiting (approval is human-paced; TOCTOU).
        approved_names, ident_error = await capture_identities(
            target_names, lambda t: _fetch_rule_name(t, rule_id),
            what=f"rule {rule_id}", must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_name = approved_names[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            await _verify_rule_identity(
                name, rule_id, approved_names[name], "toggle_rule_enabled",
            )
            resp = await request(
                name, "PUT",
                f"/sec/v1/rules/{rule_id}/enabled",
                json={"enabled": enabled},
            )
            ensure_success(resp)
            body = resp.json()
            if body.get("error"):
                raise RuntimeError(body.get("errorMessage", body["error"]))
            logger.info("Rule %s ('%s') %sd on %s", rule_id, expected_name, state, name)
            return {"status": "success", "rule_name": expected_name}

        parameters: dict[str, Any] = {
            "rule_id": rule_id, "rule_name": expected_name, "enabled": enabled,
            "instances": target_names,
        }
        return await multi_instance_write(
            tool_name="toggle_rule_enabled",
            action_summary=f"toggle_rule_enabled({rule_id} ['{expected_name}'], enabled={enabled})",
            parameters=parameters,
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"rule_id": rule_id, "enabled": enabled},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_rule(
        instance: str,
        rule_id: str,
        updates: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Update a CSE rule. Requires Teams approval.

        Fetches the rule to determine its type, then sends the update to the
        correct type-specific endpoint. For simply enabling/disabling a rule,
        prefer toggle_rule_enabled instead.

        Supports multi-instance: pass instances="all" or a comma-separated list.
        A single approval card is sent for the entire batch.

        Args:
            instance: Name of the registered Sumo Logic instance.
            rule_id: The rule's ID.
            updates: JSON string of fields to update. Placed inside a
                     {"fields": ...} wrapper automatically. Key fields: "name",
                     "score" (severity 0-10, NOT "severity"), "description",
                     "expression"/"matchExpression", "entitySelectors",
                     "tags", "summaryExpression", "groupByFields".
                     Example: '{"score": 5, "name": "New Name"}'.
            instances: Comma-separated instance names, or "all". When set,
                the update is applied across all listed instances after a
                single approval.
        """
        safe_id(rule_id, "rule_id")
        try:
            parsed_updates = json.loads(updates)
        except json.JSONDecodeError as e:
            return format_response(
                status="error",
                message=f"Invalid JSON in updates: {e}",
            )

        target_names = _resolve_targets(instance, instances)

        # Pre-flight on the first target: built-in rules (MATCH-S*, etc. —
        # the same object on every instance) cannot go through this
        # endpoint at all, so refuse before sending an approval card.
        probe_data = await request_json(target_names[0], "GET", f"/sec/v1/rules/{rule_id}")
        builtin_err = _builtin_rule_error(probe_data.get("data", probe_data), rule_id)
        if builtin_err:
            return format_response(status="error", message=builtin_err)

        # Identity capture before the card (TOCTOU rule): user-rule IDs
        # (MATCH-U*) are assigned per instance, so one ID can name a
        # different rule elsewhere. toggle/delete verified names; update did
        # not (2026-09-03 review) — the approver saw only the ID.
        approved_names, ident_error = await capture_identities(
            target_names, lambda t: _fetch_rule_name(t, rule_id), what=f"rule {rule_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            data = await request_json(name, "GET", f"/sec/v1/rules/{rule_id}")
            rule = data.get("data", data)
            if rule.get("name", "") != approved_names[name]:
                raise identity_drift_error(
                    name, f"rule {rule_id}", rule.get("name", ""),
                    approved_names[name], "update_rule",
                )
            # Per-instance re-check: a user-rule ID on another instance could
            # name a built-in there.
            builtin_err_here = _builtin_rule_error(rule, rule_id)
            if builtin_err_here:
                raise RuntimeError(builtin_err_here)
            rule_type = rule.get("ruleType", "")

            path_segment = _rule_type_to_path(rule_type)
            if not path_segment:
                raise RuntimeError(f"Unknown rule type '{rule_type}'")

            merged = {k: v for k, v in rule.items() if k not in (
                "ruleType", "id", "ruleId", "contentType", "ruleSource",
                "created", "createdBy", "lastUpdated", "lastUpdatedBy",
                "deleted", "status", "signalCount07d", "signalCount24h",
                "hasOverride", "parentJaskId",
                "windowSizeName",
                *(k for k in rule if k.endswith("Override")),
            )}
            merged = _normalize_rule_for_put(merged)
            merged.update(parsed_updates)

            resp = await request(
                name, "PUT",
                f"/sec/v1/rules/{path_segment}/{rule_id}",
                json={"fields": merged},
            )
            ensure_success(resp)
            body = resp.json()
            if body.get("error"):
                raise RuntimeError(body.get("errorMessage", body["error"]))
            logger.info("Rule %s (%s) updated on %s", rule_id, rule_type, name)
            return {"status": "success"}

        return await multi_instance_write(
            tool_name="update_rule",
            action_summary=f"update_rule({rule_id}, {updates})",
            parameters={
                "rule_id": rule_id, "rule_names": approved_names,
                "updates": parsed_updates, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"rule_id": rule_id, "rule_names": approved_names, "updates": parsed_updates},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def override_rule(
        instance: str,
        rule_id: str,
        overrides: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Override fields on a built-in CSE rule. Requires Teams approval.

        Use this instead of update_rule for built-in Sumo rules (ruleSource="sumo")
        that cannot be directly updated. Only the specified fields are overridden;
        unspecified fields keep their original values.

        Supports multi-instance: pass instances="all" or a comma-separated list.
        A single approval card is sent for the entire batch.

        The CSE API only allows overriding specific fields per rule type.
        Core detection logic (expression, matchExpression, triggerExpression,
        expressionsAndLimits, aggregationFunctions, filterExpression) CANNOT
        be overridden — use a tuning expression to exclude patterns instead.

        Common override fields (all types): tuningExpressionIds, isPrototype,
        entitySelectors, name, ruleDescription, summaryExpression,
        suppressionWindowSize, tags.

        Additional fields vary by type:
        - templated match: descriptionExpression, nameExpression, scoreMapping
        - threshold: description, groupByFields, limit, score, windowSize
        - chain: description, groupByFields, score, windowSize, limits
        - aggregation: descriptionExpression, groupByFields, nameExpression,
          scoreMapping, windowSize
        - first-seen: baselineWindowSize, descriptionExpression, groupByFields,
          nameExpression, retentionWindowSize, score
        - outlier: nameExpression, floorValue, groupByFields,
          descriptionExpression, baselineWindowSize, deviationThreshold,
          retentionWindowSize, score, windowSize

        To enable/disable a rule, use toggle_rule_enabled instead.

        Args:
            instance: Name of the registered Sumo Logic instance.
            rule_id: The rule's ID (e.g. "THRESHOLD-S00098", "MATCH-S00527").
            overrides: JSON string of fields to override
                (e.g. '{"score": 0}' or '{"suppressionWindowSize": 3600000}').
            instances: Comma-separated instance names, or "all". When set,
                the override is applied across all listed instances after a
                single approval.
        """
        safe_id(rule_id, "rule_id")
        target_names = _resolve_targets(instance, instances)
        try:
            parsed = json.loads(overrides)
        except json.JSONDecodeError as e:
            return format_response(
                status="error",
                message=f"Invalid JSON in overrides: {e}",
            )

        # Pre-flight: fetch the rule from the first instance to determine
        # its type, then reject any fields the override API won't accept.
        # NOTE: field validation uses only the first instance's rule type.
        # Other instances may have different rule types (custom rules with
        # matching IDs but different creation order). The per-instance
        # override endpoint will still reject invalid fields individually.
        probe_instance = target_names[0]
        if len(target_names) > 1:
            logger.info(
                "override_rule: field validation based on %s only; "
                "%d other instance(s) may differ", probe_instance, len(target_names) - 1
            )
        probe_data = await request_json(probe_instance, "GET", f"/sec/v1/rules/{rule_id}")
        probe_rule = probe_data.get("data", probe_data)
        probe_type = probe_rule.get("ruleType", "")
        probe_path = _rule_type_to_path(probe_type)
        if not probe_path:
            return format_response(
                status="error",
                message=f"Unknown rule type '{probe_type}'. Known types: {sorted(set(_RULE_TYPE_TO_PATH.values()))}",
            )

        allowed = _OVERRIDE_FIELDS_BY_TYPE.get(probe_path)
        if allowed is not None:
            bad = set(parsed.keys()) - allowed
            if bad:
                return format_response(
                    status="error",
                    message=(
                        f"Cannot override field(s) {sorted(bad)} on {probe_type} rules. "
                        f"The CSE API only supports overriding: {sorted(allowed)}. "
                        f"To modify the rule's expression, use a tuning expression instead."
                    ),
                )

        approved_names, ident_error = await capture_identities(
            target_names, lambda t: _fetch_rule_name(t, rule_id), what=f"rule {rule_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            # Re-fetch at execution time (approval is human-paced) and check
            # the ID still names what the card said.
            data = await request_json(name, "GET", f"/sec/v1/rules/{rule_id}")
            rule = data.get("data", data)
            if rule.get("name", "") != approved_names[name]:
                raise identity_drift_error(
                    name, f"rule {rule_id}", rule.get("name", ""),
                    approved_names[name], "override_rule",
                )
            rule_type = rule.get("ruleType", "")
            path_segment = _rule_type_to_path(rule_type)
            if not path_segment:
                raise RuntimeError(f"Unknown rule type '{rule_type}'")

            resp = await request(
                name, "PUT",
                f"/sec/v1/rules/{path_segment}/{rule_id}/override",
                json={"fields": parsed},
            )
            ensure_success(resp)
            logger.info("Rule %s overridden on %s", rule_id, name)
            return {"status": "success"}

        return await multi_instance_write(
            tool_name="override_rule",
            action_summary=f"override_rule({rule_id}, {overrides})",
            parameters={
                "rule_id": rule_id, "rule_names": approved_names,
                "overrides": parsed, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"rule_id": rule_id, "overrides": parsed},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_rule(
        instance: str,
        rule_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a CSE rule. Requires Teams approval.

        This is destructive — the rule will stop generating signals and cannot
        be recovered.

        Supports multi-instance: pass instances="all" or a comma-separated list.
        A single approval card is sent for the entire batch.

        IMPORTANT: Rule IDs are auto-assigned per instance and NOT portable
        across instances — the same ID can point to a different rule elsewhere.
        The rule's name is resolved on every target before the approval card
        is sent (so the approver sees what the ID names), a fan-out is
        refused when the ID names different rules across targets, and the
        name is re-verified immediately before each delete; a rule that
        changed while the card sat waiting lands in the per-instance errors
        map.

        Args:
            instance: Name of the registered Sumo Logic instance.
            rule_id: The rule's ID (e.g. "MATCH-U00011", "THRESHOLD-U00003").
            instances: Comma-separated instance names, or "all". When set,
                the delete is applied across all listed instances after a
                single approval.
        """
        safe_id(rule_id, "rule_id")
        target_names = _resolve_targets(instance, instances)

        # Identity capture on EVERY target before the card — ALWAYS, not
        # only for fan-outs (2026-08-28 review port from qualys-mcp): the
        # approver must see which rule the ID names, a fan-out is refused
        # when the ID names different rules across targets, and the
        # apply-time identity check must also protect the single-instance
        # path (approval is human-paced; TOCTOU).
        approved_names, ident_error = await capture_identities(
            target_names, lambda t: _fetch_rule_name(t, rule_id),
            what=f"rule {rule_id}", must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_name = approved_names[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            # Re-fetch at execution time: aborts when the rule changed after
            # the card was approved.
            await _verify_rule_identity(name, rule_id, approved_names[name], "delete_rule")
            resp = await request(name, "DELETE", f"/sec/v1/rules/{rule_id}")
            ensure_success(resp)
            logger.info("Rule %s ('%s') deleted on %s", rule_id, expected_name, name)
            return {"status": "success", "rule_name": expected_name}

        name_suffix = f" ['{expected_name}']"
        parameters: dict[str, Any] = {
            "rule_id": rule_id,
            "rule_name": expected_name,
            "instances": target_names,
        }
        # Irreversible: user-created rules have no soft-delete in CSE; once gone,
        # the rule definition is lost. Always card-gated in enforce mode.
        return await multi_instance_write(
            tool_name="delete_rule",
            action_summary=f"delete_rule({rule_id}{name_suffix})",
            parameters=parameters,
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"rule_id": rule_id},
        )

