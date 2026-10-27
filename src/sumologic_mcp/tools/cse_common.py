"""Shared helpers for CSE tool modules."""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from ..util import parse_time

logger = logging.getLogger(__name__)

# Fields the CSE list APIs support in the q DSL (union of /signals and /insights).
# Unrecognised fields fall back to client-side filtering.
_API_SAFE_Q_FIELDS = {
    "assignee", "closed", "confidence", "contentType", "created",
    "description", "enrichment", "entity.hostname", "entity.id",
    "entity.ip", "entity.sensorZone", "entity.type", "entity.username",
    "entity.value", "id", "insightId", "involvedEntities.id",
    "involvedEntities.type", "involvedEntities.value", "name", "product",
    "prototype", "readableId", "records", "resolution", "ruleId",
    "ruleType", "sensorZone", "serialId", "severity", "stage", "status",
    "statusId", "subResolution", "suppressed", "tag", "timestamp",
    "triageVerdict", "vendor",
}
# Lowercase → canonical case. The CSE API rejects wrong-case field names with HTTP 400.
_API_SAFE_Q_FIELDS_CANONICAL = {f.lower(): f for f in _API_SAFE_Q_FIELDS}


# Per-endpoint field sets sourced from sumologic-CSE-api.yaml. The DSL syntax
# (quoting, case-sensitivity, operators) is shared across endpoints; only the
# valid field set differs.

_API_SAFE_Q_FIELDS_RULES = {
    "category", "created", "createdBy", "enabled", "hasOverride", "id",
    "isPrototype", "lastUpdated", "lastUpdatedBy", "name", "ruleSource",
    "ruleType", "score", "severity", "signalCount07D", "signalCount24H",
    "status", "stream", "tag",
}

_API_SAFE_Q_FIELDS_ENTITIES = {
    "activityScore", "criticality", "hasIndicator", "hostname", "id", "ip",
    "lastSeen", "recentSignalSeverity", "reputation", "sensorZone", "tag",
    "type", "username", "value", "whitelisted",
}

_API_SAFE_Q_FIELDS_LOG_MAPPINGS = {
    "created", "createdBy", "enabled", "eventIdPattern", "id", "isCustom",
    "isStructured", "lastUpdated", "lastUpdatedBy", "logFormat", "name",
    "parentId", "patternName", "product", "recordCount07D", "recordCount24H",
    "recordType", "source", "vendor",
}

# Identical sets for /match-list-items and /suppress-list-items per the spec.
_API_SAFE_Q_FIELDS_LIST_ITEMS = {
    "active", "created", "description", "expirationDate", "id", "listName",
    "targetColumn", "value",
}


def _build_query_string(params: dict[str, Any]) -> str:
    """Build a query string from non-empty params, URL-encoding values."""
    parts = [f"{k}={quote(str(v), safe='')}" for k, v in params.items() if v not in ("", None)]
    return "&".join(parts)


def _normalize_value(v: str) -> str:
    """Normalize a filter value for comparison: lowercase, underscores → spaces."""
    return v.lower().replace("_", " ")


def _value_is_dsl_operator(value: str) -> bool:
    """Return True if value is a DSL operator/range/numeric/boolean — leave it unquoted.

    The Sumo CSE DSL supports unquoted operator forms:
      - `>5`, `<5`, `>=5`, `<=5` — comparisons
      - `5..10` — numeric range
      - `in("a","b")`, `contains("foo")` — function operators
      - bare numbers (5, 5.0) and booleans (true/false)
    Plain string values must be quoted: `field:"value"`. Unquoted hyphenated
    strings (e.g. `MATCH-S00150`) get mis-parsed and silently return 0 results.
    """
    if not value:
        return False
    if value[0] in "<>(":
        return True
    # Word-prefixed function operators: in("a","b"), contains("foo"), etc.
    if re.match(r"^\w+\(", value):
        return True
    if ".." in value:
        return True
    if value.lower() in ("true", "false"):
        return True
    try:
        float(value)
        return True
    except ValueError:
        return False


def _parse_q_clauses(
    q: str,
    allowed_fields: set[str] | None = None,
) -> tuple[str, list[tuple[str, str]]]:
    """Parse a q string into API-safe portion and unknown-field tokens.

    Handles: field:value, field:"quoted value", -field:value (negation),
    joined by AND/spaces.
    Returns (api_q, unknown_field_tokens) where unknown_field_tokens is
    [(field, value), ...] — tokens whose field name wasn't in the allowed set.
    The caller decides whether to apply them as client-side filters
    (signals/insights pattern) or drop them with a warning (list_rules and
    other endpoint-specific tools).

    A leading ``-`` negates a clause (``-status:"closed"``, as documented in
    the CSE spec's bulk-update filter examples) and is forwarded to the API
    with the field canonicalized. A negated clause on an unknown field
    raises ValueError: it can be neither forwarded nor applied client-side,
    and the old behaviour — treating ``-status`` as an unknown field name —
    produced a silent zero-result client filter.

    Normalizes for the Sumo CSE DSL:
    - Field names are canonicalized to the casing the API expects (e.g.
      `ruleid` → `ruleId`); wrong casing causes HTTP 400 "Invalid field name".
    - Plain string values are wrapped in quotes; the DSL parses unquoted
      hyphenated values (e.g. `MATCH-S00150`) as operators and returns 0
      silently. Numeric, boolean, range, and operator values pass through
      unquoted so DSL operators (`>5`, `5..10`, `in(...)`, etc.) still work.

    Args:
        q: The user-supplied query string.
        allowed_fields: Set of canonical-case field names valid on this
            endpoint. When None, defaults to the signals+insights union
            (_API_SAFE_Q_FIELDS) for backward compatibility.
    """
    if not q:
        return "", []

    if allowed_fields is None:
        canonical_map = _API_SAFE_Q_FIELDS_CANONICAL
    else:
        canonical_map = {f.lower(): f for f in allowed_fields}

    # Match [-]field:value tokens: an optional leading "-" negates the clause;
    # the field itself may be dotted (entity.ip) and may contain hyphens
    # after the first character so `foo-bar:x` still reads as one unknown
    # field rather than a negated `bar`.
    # Value alternatives, in priority order:
    #   1. "quoted value"            — may contain spaces
    #   2. func("a b","c") / in(...)  — balanced parenthesized operator whose
    #      arguments may be quoted strings containing spaces/commas; a plain
    #      \S+ would split at the first internal space and drop the tail
    #   3. bare \S+ value
    token_re = re.compile(
        r'(-?)([\w.][\w.-]*):'
        r'(?:"([^"]+)"'
        r'|(\w+\((?:"[^"]*"|[^()"])*\))'
        r'|(\S+))'
    )

    api_parts = []
    unknown_fields = []

    for m in token_re.finditer(q):
        negated = m.group(1) == "-"
        field_raw = m.group(2)
        was_quoted = m.group(3) is not None
        if was_quoted:
            value = m.group(3)
        elif m.group(4) is not None:
            value = m.group(4)
        else:
            value = m.group(5)
        canonical = canonical_map.get(field_raw.lower())
        if canonical is None:
            if negated:
                valid = sorted(canonical_map.values())
                raise ValueError(
                    f"Negated q-filter field '-{field_raw}' is not a field this "
                    f"endpoint can filter on, so the exclusion cannot be applied. "
                    f"Valid fields: {valid}."
                )
            unknown_fields.append((field_raw, value))
            continue
        prefix = "-" if negated else ""
        if not was_quoted and _value_is_dsl_operator(value):
            api_parts.append(f"{prefix}{canonical}:{value}")
        else:
            api_parts.append(f'{prefix}{canonical}:"{value}"')

    # If nothing was parseable as field:value, pass entire q to API as-is
    if not api_parts and not unknown_fields:
        return q, []

    api_q = " ".join(api_parts)
    return api_q, unknown_fields


def _normalize_q_filter(
    q: str,
    allowed_fields: set[str],
) -> tuple[str, dict[str, Any] | None, str | None]:
    """Normalize a q-filter for an endpoint and decide how to surface unknown fields.

    Returns (api_q, extra, error):
    - All tokens valid (or q empty / bare text): (api_q, None, None) — proceed.
    - Some valid, some unknown: (api_q, {"warning": ...}, None) — proceed and
      surface the warning via store_and_profile's extra channel.
    - All tokens unknown (q non-empty, api_q empty): ("", None, error_message)
      — caller should return an error rather than calling the API with no
      filter, which would otherwise quietly produce an unfiltered full fetch.
    - A negated clause on an unknown field (``-bogus:"x"``): ("", None,
      error_message) — an exclusion that cannot be forwarded must not be
      dropped, since dropping it silently widens the result.

    The split matters because an "everything dropped" call would silently
    fetch the entire list and tack a warning on the side; users almost always
    intend the filter, so refusing is the safer default.
    """
    try:
        api_q, unknown = _parse_q_clauses(q, allowed_fields=allowed_fields)
    except ValueError as e:
        return "", None, str(e)
    if not unknown:
        return api_q, None, None
    names = sorted({f for f, _ in unknown})
    valid = sorted(allowed_fields)
    if q and not api_q:
        error = (
            f"All q-filter fields are unknown: {names}. "
            f"Valid fields for this endpoint: {valid}."
        )
        return "", None, error
    msg = f"Dropped unknown field(s) {names} from q-filter. Valid fields: {valid}."
    logger.warning(msg)
    return api_q, {"warning": msg}, None


def _filter_by_q(items: list[dict[str, Any]], clauses: list[tuple[str, str]]) -> list[dict[str, Any]]:
    """Apply field:value filter clauses client-side with normalized matching.

    Matching is case-insensitive and treats underscores as spaces so that
    e.g. "true_positive" matches "True Positive".
    For nested object fields (like status.displayName), checks both the raw
    value and common sub-fields (.name, .displayName).
    """
    if not clauses:
        return items

    result = []
    for item in items:
        match = True
        for field, expected in clauses:
            norm_expected = _normalize_value(expected)
            actual = item.get(field)
            if actual is None:
                match = False
                break
            # Handle object fields (e.g. status is {"name": "closed", "displayName": "Closed"})
            if isinstance(actual, dict):
                obj_values = [_normalize_value(str(v)) for v in actual.values() if v is not None]
                if norm_expected not in obj_values:
                    match = False
                    break
            else:
                if _normalize_value(str(actual)) != norm_expected:
                    match = False
                    break
        if match:
            result.append(item)

    logger.info(
        "_filter_by_q: client-side filters %s reduced %d → %d items",
        clauses, len(items), len(result),
    )
    return result


_TIMESTAMP_FIELDS = ("created", "timestamp", "createdAt", "created_at", "updated")

_FRACTION_RE = re.compile(r"^(.*T\d\d:\d\d:\d\d)\.(\d+)(.*)$")


def _parse_timestamp(value: Any) -> datetime | None:
    """Parse a CSE timestamp into an aware UTC datetime; None if unparseable.

    Accepts ISO 8601 with a ``Z`` suffix, a UTC offset, or no zone (taken
    as UTC — CSE reports UTC), any number of fractional-second digits, and
    epoch seconds or milliseconds.
    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            seconds = value / 1000 if value > 1e11 else value
            return datetime.fromtimestamp(seconds, tz=timezone.utc)
        except (OSError, OverflowError, ValueError):
            return None
    s = str(value).strip()
    if not s:
        return None
    if s.isdigit():
        return _parse_timestamp(int(s))
    if s[-1] in "Zz":
        s = s[:-1] + "+00:00"
    m = _FRACTION_RE.match(s)
    if m and len(m.group(2)) > 6:  # fromisoformat takes at most microseconds
        s = f"{m.group(1)}.{m.group(2)[:6]}{m.group(3)}"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _parse_bound(value: str, name: str) -> datetime | None:
    """Resolve a from_time/to_time argument to an aware UTC datetime."""
    if not value:
        return None
    # Relative values resolve to a naive UTC wall clock; absolute values
    # pass through parse_time untouched, so an offset survives to here.
    dt = _parse_timestamp(parse_time(value))
    if dt is None:
        raise ValueError(
            f"{name}={value!r} is not a recognised time — use a relative value "
            f"(\"-7d\", \"-24h\", \"now\") or ISO 8601 "
            f"(\"2026-05-01T10:00:00Z\"; UTC offsets are honoured)."
        )
    return dt


def _filter_by_time(
    items: list[dict[str, Any]],
    from_time: str,
    to_time: str,
    time_field: str = "",
) -> list[dict[str, Any]]:
    """Filter items to a time range using a timestamp field.

    Bounds and item timestamps are compared as instants (aware UTC
    datetimes), so an offset-bearing bound such as
    ``2026-05-01T09:00:00+02:00`` means 07:00Z. The old lexical compare of
    the first 19 characters ignored offsets entirely. Items whose
    timestamp cannot be parsed are kept (and logged) rather than silently
    dropped.

    Args:
        items: List of dicts to filter.
        from_time: Start time — relative ("-7d") or ISO 8601. Empty string = no lower bound.
        to_time: End time — relative ("now") or ISO 8601. Empty string = no upper bound.
        time_field: Field name containing the timestamp. If empty, auto-detects
                    from the first item by checking common timestamp field names.

    Returns:
        Filtered list of items within the time range.

    Raises:
        ValueError: when a bound is not a recognisable time.
    """
    if not from_time and not to_time:
        return items

    # Auto-detect time field from the first item if not specified
    if not time_field and items:
        for candidate in _TIMESTAMP_FIELDS:
            if candidate in items[0]:
                time_field = candidate
                break
        if not time_field:
            logger.warning("_filter_by_time: no timestamp field found in item keys %s", list(items[0].keys()))
            return items
        logger.debug("_filter_by_time: auto-detected time field '%s'", time_field)

    from_dt = _parse_bound(from_time, "from_time")
    to_dt = _parse_bound(to_time, "to_time")

    result = []
    unparseable = 0
    for item in items:
        ts = item.get(time_field, "")
        if not ts:
            continue
        dt = _parse_timestamp(ts)
        if dt is None:
            # Cannot place it in time: keep it visible rather than drop it.
            unparseable += 1
            result.append(item)
            continue
        if from_dt and dt < from_dt:
            continue
        if to_dt and dt > to_dt:
            continue
        result.append(item)
    if unparseable:
        logger.warning(
            "_filter_by_time: %d item(s) had an unparseable %r value and were kept",
            unparseable, time_field,
        )
    return result
