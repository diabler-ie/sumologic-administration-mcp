"""CSE-aware search tools for sec_signal and sec_record_* partitions.

Typed wrappers around run_search_job that encode the CSE schema gotchas
(lowercase field names, JSON entities extraction, suppressedreasons handling)
so callers don't have to remember them.

Each tool accepts ``extra_filter`` and ``extra_pipe`` escape hatches for cases
the typed params don't cover — falls back to behaving like a thin run_search
wrapper without losing the typed plumbing.

The CSE NormalizedSecurityView partitions are queried via ``_index=<name>``.
Use ``list_partitions`` to discover what exists per instance.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..cache import search_result_response
from ..client import run_search_job
from ..query_lint import format_lint_warning, lint_query
from ..util import format_response, parse_bool_arg, parse_id_list, tool_safe
from ..multi import multi_instance

logger = logging.getLogger(__name__)

# Bounds for limit. Sumo accepts higher but the LLM-context cost balloons.
_LIMIT_MIN = 1
_LIMIT_MAX = 10_000


def _clamp_limit(limit: int) -> int:
    """Clamp a user-supplied limit to a safe range."""
    return max(_LIMIT_MIN, min(int(limit), _LIMIT_MAX))


def validate_pivot_type(type: str | None) -> str | None:
    """Return a warning message if a pivot type is specified but unknown.

    Returns None for empty / unspecified type (which intentionally fans out
    across all entity fields) and for known types. Returns a human-readable
    warning string for unknown types so callers can fold it into the response.
    """
    if not type:
        return None
    if type.lower().strip() in _PIVOT_FIELDS_BY_TYPE:
        return None
    valid = sorted(_PIVOT_FIELDS_BY_TYPE.keys())
    return (
        f"Unknown pivot type {type!r}. Valid types: {valid}. "
        "Falling back to searching every known entity field family."
    )


# ---------------------------------------------------------------------------
# Query-building helpers (module-level so tests can import them directly).
# ---------------------------------------------------------------------------

def _quote(value: str) -> str:
    """Quote a string value for use inside a Sumo log search query."""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _scope_eq(field: str, value: str | None) -> str | None:
    """Build a scope-line ``field="value"`` clause, or None if value is empty."""
    if value is None or value == "":
        return None
    return f'{field}={_quote(value)}'


def _scope_eq_or_list(field: str, values: str | list[str] | None) -> str | None:
    """Build a scope clause for one value or an OR'd list of values."""
    if not values:
        return None
    if isinstance(values, str):
        return _scope_eq(field, values)
    parts = [f'{field}={_quote(v)}' for v in values if v]
    if not parts:
        return None
    if len(parts) == 1:
        return parts[0]
    return "(" + " OR ".join(parts) + ")"


def _append_extra_pipe(pipe_parts: list[str], extra_pipe: str) -> None:
    """Append an extra_pipe fragment with a leading | if the caller omitted it."""
    if not extra_pipe:
        return
    fragment = extra_pipe.strip()
    if not fragment:
        return
    if not fragment.startswith("|"):
        fragment = "| " + fragment
    pipe_parts.append(fragment)


def _assemble(scope_parts: list[str], pipe_parts: list[str]) -> str:
    """Join scope and pipe segments into a final query string."""
    scope = " ".join(p for p in scope_parts if p)
    pipes = " ".join(p for p in pipe_parts if p)
    return f"{scope} {pipes}".strip()


def build_signals_query(
    ruleid: str | list[str] | None = None,
    rule_name_contains: str | None = None,
    entity_value: str | None = None,
    entity_type: str | None = None,
    severity_min: int | None = None,
    severity_max: int | None = None,
    mitre_tactic: str | None = None,
    mitre_technique: str | None = None,
    include_suppressed: bool = False,
    group_by: list[str] | None = None,
    limit: int = 100,
    extra_filter: str = "",
    extra_pipe: str = "",
) -> str:
    """Construct a sec_signal log search query from typed params.

    See query_signals tool for parameter semantics.
    """
    limit = _clamp_limit(limit)
    scope_parts: list[str] = ["_index=sec_signal"]
    rid = _scope_eq_or_list("ruleid", ruleid)
    if rid:
        scope_parts.append(rid)
    if extra_filter:
        scope_parts.append(extra_filter)

    pipe_parts: list[str] = []
    if rule_name_contains:
        pipe_parts.append(f"| where rulename matches {_quote('*' + rule_name_contains + '*')}")
    if entity_value:
        pipe_parts.append(f"| where entities contains {_quote(entity_value)}")
    if entity_type:
        needle = f'"type":"{entity_type}"'
        pipe_parts.append(f"| where entities contains {_quote(needle)}")
    if severity_min is not None or severity_max is not None:
        pipe_parts.append("| todouble(severity) as sev_num")
        if severity_min is not None:
            pipe_parts.append(f"| where sev_num >= {severity_min}")
        if severity_max is not None:
            pipe_parts.append(f"| where sev_num <= {severity_max}")
    if mitre_tactic:
        # Anchor on the `_mitreAttackTactic:` prefix so TA0001 doesn't match
        # supersets like TA00010 or partial-overlap IDs.
        pipe_parts.append(
            f"| where tags contains {_quote('_mitreAttackTactic:' + mitre_tactic)}"
        )
    if mitre_technique:
        pipe_parts.append(
            f"| where tags contains {_quote('_mitreAttackTechnique:' + mitre_technique)}"
        )
    if not include_suppressed:
        # Unsuppressed signals have NO suppressedreasons value in the index —
        # the list-API's `[]` serializes to an absent field, so `= "[]"` and
        # `= ""` both match nothing, ever. The old `= "[]"` form made every
        # default-mode query return 0 signals. Verified live 2026-07-15 on
        # two production instances (docs/decisions.md).
        pipe_parts.append("| where isEmpty(suppressedreasons)")

    needs_entity_extract = bool(
        group_by and any(g in ("entity_value", "entity_type") for g in group_by)
    )
    if needs_entity_extract:
        pipe_parts.append('| json field=entities "[0].value" as entity_value')
        pipe_parts.append('| json field=entities "[0].type" as entity_type')
    if group_by and "suppressed" in group_by:
        # `suppressed` is a list-API object field, not an index field —
        # grouping by it directly silently zeroes the whole scan. Derive it.
        pipe_parts.append(
            '| if(isEmpty(suppressedreasons), "false", "true") as suppressed'
        )

    if group_by:
        pipe_parts.append("| count by " + ", ".join(group_by))
        pipe_parts.append("| sort by _count desc")
    # extra_pipe BEFORE the limit: a `where` there must narrow the full
    # result set, and an aggregation must see every row — appended after
    # `| limit N` they silently operated on the first N rows only.
    _append_extra_pipe(pipe_parts, extra_pipe)
    pipe_parts.append(f"| limit {limit}")
    return _assemble(scope_parts, pipe_parts)


def build_records_query(
    index: str = "sec_record_*",
    mapper_name: str | None = None,
    vendor: str | None = None,
    product: str | None = None,
    source_category: str | None = None,
    user_username: str | None = None,
    srcdevice_ip: str | None = None,
    device_hostname: str | None = None,
    normalizedaction: str | None = None,
    success: bool | None = None,
    group_by: list[str] | None = None,
    limit: int = 100,
    extra_filter: str = "",
    extra_pipe: str = "",
) -> str:
    """Construct a sec_record_* log search query from typed params."""
    limit = _clamp_limit(limit)
    scope_parts: list[str] = [f"_index={index}"]
    for field, value in (
        ("metadata_mappername", mapper_name),
        ("metadata_vendor", vendor),
        ("metadata_product", product),
        ("metadata_sourcecategory", source_category),
        ("user_username", user_username),
        ("srcdevice_ip", srcdevice_ip),
        ("device_hostname", device_hostname),
        ("normalizedaction", normalizedaction),
    ):
        clause = _scope_eq(field, value)
        if clause:
            scope_parts.append(clause)
    if success is not None:
        scope_parts.append(f"success={'true' if success else 'false'}")
    if extra_filter:
        scope_parts.append(extra_filter)

    pipe_parts: list[str] = []
    if group_by:
        pipe_parts.append("| count by " + ", ".join(group_by))
        pipe_parts.append("| sort by _count desc")
    _append_extra_pipe(pipe_parts, extra_pipe)
    pipe_parts.append(f"| limit {limit}")
    return _assemble(scope_parts, pipe_parts)


def build_failures_query(
    group_by: str = "_sourcecategory",
    compare_to_success: bool = False,
    limit: int = 50,
    extra_filter: str = "",
    extra_pipe: str = "",
) -> str:
    """Construct a sec_record_failure log search query.

    With compare_to_success=True, queries the full sec_record_* set and
    computes failure rate per group, since failure records preserve
    _sourcecategory the same way successful records do.
    """
    limit = _clamp_limit(limit)
    if compare_to_success:
        scope_parts = ["_index=sec_record_*"]
        if extra_filter:
            scope_parts.append(extra_filter)
        pipe_parts = [
            '| if(_view = "sec_record_failure", 1, 0) as is_failure',
            f"| count as total, sum(is_failure) as failures by {group_by}",
            "| failures / total * 100 as failure_pct",
            "| sort by failure_pct desc",
        ]
    else:
        scope_parts = ["_index=sec_record_failure"]
        if extra_filter:
            scope_parts.append(extra_filter)
        pipe_parts = [
            f"| count by {group_by}",
            "| sort by _count desc",
        ]
    _append_extra_pipe(pipe_parts, extra_pipe)
    pipe_parts.append(f"| limit {limit}")
    return _assemble(scope_parts, pipe_parts)


def build_endpoint_query(
    process_name: str | None = None,
    parent_process_name: str | None = None,
    commandline_contains: str | None = None,
    parent_commandline_contains: str | None = None,
    file_path: str | None = None,
    file_basename: str | None = None,
    file_hash: str | None = None,
    user_username: str | None = None,
    device_hostname: str | None = None,
    group_by: list[str] | None = None,
    limit: int = 100,
    extra_filter: str = "",
    extra_pipe: str = "",
) -> str:
    """Construct a sec_record_endpoint log search query."""
    limit = _clamp_limit(limit)
    scope_parts: list[str] = ["_index=sec_record_endpoint"]
    for field, value in (
        ("baseimage", process_name),
        ("parentbaseimage", parent_process_name),
        ("file_path", file_path),
        ("file_basename", file_basename),
        ("file_hash", file_hash),
        ("user_username", user_username),
        ("device_hostname", device_hostname),
    ):
        clause = _scope_eq(field, value)
        if clause:
            scope_parts.append(clause)
    if extra_filter:
        scope_parts.append(extra_filter)

    pipe_parts: list[str] = []
    if commandline_contains:
        pipe_parts.append(f"| where commandline matches {_quote('*' + commandline_contains + '*')}")
    if parent_commandline_contains:
        pipe_parts.append(f"| where parentcommandline matches {_quote('*' + parent_commandline_contains + '*')}")

    if group_by:
        pipe_parts.append("| count by " + ", ".join(group_by))
        pipe_parts.append("| sort by _count desc")
    _append_extra_pipe(pipe_parts, extra_pipe)
    pipe_parts.append(f"| limit {limit}")
    return _assemble(scope_parts, pipe_parts)


# Maps entity-type hint to the normalized record fields to OR across.
_PIVOT_FIELDS_BY_TYPE: dict[str, tuple[str, ...]] = {
    "ip": ("srcdevice_ip", "device_ip", "dstdevice_ip"),
    "user": ("user_username", "targetuser_username", "user_email"),
    "hostname": ("device_hostname", "srcdevice_hostname", "dstdevice_hostname"),
    "domain": ("dns_query", "http_url_rootdomain"),
    "hash": ("file_hash", "file_hash_sha256", "file_hash_md5"),
}


def build_pivot_query(
    value: str,
    type: str | None = None,
    limit: int = 100,
    extra_pipe: str = "",
) -> str:
    """Construct a cross-partition entity pivot query.

    Searches all sec_record_* partitions for the value across the normalized
    fields that match the entity type. Returns a breakdown by _view and
    normalizedaction so the analyst sees what kind of records hit and what
    action they recorded — the investigation-start view.

    If type is None, ORs across every known entity-field set.
    """
    limit = _clamp_limit(limit)
    quoted = _quote(value)
    type_norm = (type or "").lower().strip()
    if type_norm and type_norm in _PIVOT_FIELDS_BY_TYPE:
        fields = _PIVOT_FIELDS_BY_TYPE[type_norm]
    else:
        seen: set[str] = set()
        fields = tuple(
            f for group in _PIVOT_FIELDS_BY_TYPE.values()
            for f in group if not (f in seen or seen.add(f))
        )
    or_clauses = " OR ".join(f"{f}={quoted}" for f in fields)
    scope = f"_index=sec_record_* ({or_clauses})"

    pipe_parts = [
        "| count by _view, normalizedaction",
        "| sort by _count desc",
    ]
    _append_extra_pipe(pipe_parts, extra_pipe)
    pipe_parts.append(f"| limit {limit}")
    return _assemble([scope], pipe_parts)


# ---------------------------------------------------------------------------
# Tool registration.
# ---------------------------------------------------------------------------

async def _run(instance: str, query: str, from_time: str, to_time: str,
               timeout_seconds: int, max_results: int,
               result_type: str = "auto", warning: str | None = None,
               cache_label: str = "cse_search") -> str:
    """Execute a built query and return the JSON-encoded result.

    Same response policy as search.py (search_result_response): large
    results get cached and a schema profile is returned instead of inline
    JSON, so callers can pull fields selectively via query_cached without
    overflowing context.
    """
    # Typed builders compose valid predicates, but extra_filter/extra_pipe
    # are raw caller fragments — lint the full composed query.
    lint = lint_query(query)
    if lint:
        note = format_lint_warning(lint)
        warning = f"{warning} | {note}" if warning else note

    logger.info("cse_search query on %s: %r (%s..%s)", instance, query[:160], from_time, to_time)
    result = await run_search_job(
        instance_name=instance,
        query=query,
        from_time=from_time,
        to_time=to_time,
        timeout_seconds=timeout_seconds,
        max_results=max_results,
        result_type=result_type,
    )
    if warning:
        # Merge with any client-level warning (e.g. timeout/partial results)
        existing = result.get("warning")
        result["warning"] = f"{existing} | {warning}" if existing else warning

    return search_result_response(result, source_label=f"{cache_label}:{instance}")


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def query_signals(
        instance: str,
        ruleid: str = "",
        rule_name_contains: str = "",
        entity_value: str = "",
        entity_type: str = "",
        severity_min: int = -1,
        severity_max: int = -1,
        mitre_tactic: str = "",
        mitre_technique: str = "",
        include_suppressed: bool = False,
        from_time: str = "-24h",
        to_time: str = "now",
        group_by: str = "",
        limit: int = 100,
        extra_filter: str = "",
        extra_pipe: str = "",
        timeout_seconds: int = 300,
    ) -> str:
        """[READ] Query CSE signals (_index=sec_signal) with typed filters.

        Builds the query string for you and handles the JSON `entities`
        extraction when grouping by entity. Suppressed signals are filtered
        out by default — set include_suppressed=true to include them.

        Args:
            instance: Name of the registered Sumo Logic instance.
            ruleid: Rule ID to filter by, or comma-separated list (e.g. "MATCH-S00150"
                    or "MATCH-S00150,FIRST-S00021").
            rule_name_contains: Substring match against the rule name (case-sensitive).
            entity_value: Substring match against the entities JSON array — finds
                          signals where this IP/user/hostname appears.
            entity_type: Filter by entity type (e.g. "_ip", "_username", "_hostname").
            severity_min: Minimum severity (0-10). -1 = no minimum.
            severity_max: Maximum severity (0-10). -1 = no maximum.
            mitre_tactic: MITRE ATT&CK tactic ID (e.g. "TA0001").
            mitre_technique: MITRE ATT&CK technique ID (e.g. "T1078").
            include_suppressed: Include suppressed signals. Default False.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            group_by: Comma-separated field list for aggregation. Special values
                      "entity_value" and "entity_type" trigger JSON extraction from
                      the entities array (e.g. "ruleid,rulename" or "entity_value"),
                      and "suppressed" is derived from suppressedreasons (it is a
                      list-API object field, NOT an index field — grouping by it
                      raw silently returns 0). Empty = return raw signals.
            limit: Max records/groups returned. Default 100.
            extra_filter: Raw query fragment appended to the scope line for cases
                          the typed params don't cover (e.g. 'attackstage="Exfiltration"').
            extra_pipe: Raw pipe operations appended after the built-in pipes
                        and BEFORE the final `| limit`, so a `where` narrows the
                        full result set and an aggregation sees every row.
            timeout_seconds: Max seconds to wait. Default 300.
        """
        # The entity filter is a substring match against the entities JSON
        # (`"type":"<value>"`), so a wrong form silently matches nothing —
        # signal entity types are underscore-prefixed ("_username", "_ip").
        if entity_type and not entity_type.startswith("_"):
            return format_response(
                status="error",
                message=(
                    f"entity_type {entity_type!r} — CSE signal entity types "
                    f"are underscore-prefixed (\"_username\", \"_ip\", "
                    f"\"_hostname\"). A bare name silently matches nothing; "
                    f"did you mean {'_' + entity_type!r}?"
                ),
            )
        # Clamp once at the tool boundary so the `| limit N` clause and
        # run_search_job's max_results always agree (limit=0 must not fetch
        # zero rows from a matching job).
        limit = _clamp_limit(limit)
        # parse_id_list accepts the comma form AND the JSON-array form; the
        # old comma-split sent '["MATCH-S00150"]' as one literal ID that
        # matched nothing.
        rule_ids_parsed = parse_id_list(ruleid, param="ruleid", example="MATCH-S00150,FIRST-S00021")
        ruleid_arg: str | list[str] | None
        ruleid_arg = rule_ids_parsed[0] if len(rule_ids_parsed) == 1 else (rule_ids_parsed or None)
        group_by_list = [g.strip() for g in group_by.split(",") if g.strip()] or None
        query = build_signals_query(
            ruleid=ruleid_arg,
            rule_name_contains=rule_name_contains or None,
            entity_value=entity_value or None,
            entity_type=entity_type or None,
            severity_min=severity_min if severity_min >= 0 else None,
            severity_max=severity_max if severity_max >= 0 else None,
            mitre_tactic=mitre_tactic or None,
            mitre_technique=mitre_technique or None,
            include_suppressed=include_suppressed,
            group_by=group_by_list,
            limit=limit,
            extra_filter=extra_filter,
            extra_pipe=extra_pipe,
        )
        result_type = "records" if group_by_list else "auto"
        return await _run(instance, query, from_time, to_time, timeout_seconds, limit, result_type)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def query_records(
        instance: str,
        index: str = "sec_record_*",
        mapper_name: str = "",
        vendor: str = "",
        product: str = "",
        source_category: str = "",
        user_username: str = "",
        srcdevice_ip: str = "",
        device_hostname: str = "",
        normalizedaction: str = "",
        success: str = "",
        from_time: str = "-24h",
        to_time: str = "now",
        group_by: str = "",
        limit: int = 100,
        extra_filter: str = "",
        extra_pipe: str = "",
        timeout_seconds: int = 300,
    ) -> str:
        """[READ] Query CSE records (_index=sec_record_*) with typed filters.

        Generic record-search wrapper. Field names use the lowercase
        normalized schema (metadata_mappername, srcdevice_ip, etc.) — CamelCase
        in this index family silently returns zero. Covers sec_record_authentication,
        sec_record_audit, sec_record_network, sec_record_email, sec_record_notification.
        Use query_endpoint_events for sec_record_endpoint and query_record_failures
        for sec_record_failure.

        Note: partition names are full words — `sec_record_authentication`, not
        `sec_record_auth`. Run list_partitions if unsure.

        Args:
            instance: Name of the registered Sumo Logic instance.
            index: Partition to query (default "sec_record_*" — wildcard).
                   The value goes after `_index=` in the search query. Valid
                   non-wildcard values: sec_record_authentication, sec_record_audit,
                   sec_record_endpoint, sec_record_email, sec_record_failure,
                   sec_record_network, sec_record_notification.
            mapper_name: Filter by metadata_mappername.
            vendor: Filter by metadata_vendor.
            product: Filter by metadata_product.
            source_category: Filter by metadata_sourcecategory.
            user_username: Filter by user_username.
            srcdevice_ip: Filter by srcdevice_ip.
            device_hostname: Filter by device_hostname.
            normalizedaction: Filter by normalizedaction (e.g. "logon", "create").
            success: Filter by success — pass "true" or "false". Empty = no filter.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            group_by: Comma-separated fields for aggregation. Empty = raw records.
            limit: Max records/groups returned. Default 100.
            extra_filter: Raw query fragment appended to the scope line.
            extra_pipe: Raw pipe operations appended after the built-in pipes
                        and BEFORE the final `| limit`, so a `where` narrows the
                        full result set and an aggregation sees every row.
            timeout_seconds: Max seconds to wait. Default 300.
        """
        limit = _clamp_limit(limit)  # keep `| limit N` and max_results in sync
        # "true"/"false"/"" only — anything else used to mean "no filter".
        success_arg = parse_bool_arg(success, "success")
        group_by_list = [g.strip() for g in group_by.split(",") if g.strip()] or None
        query = build_records_query(
            index=index,
            mapper_name=mapper_name or None,
            vendor=vendor or None,
            product=product or None,
            source_category=source_category or None,
            user_username=user_username or None,
            srcdevice_ip=srcdevice_ip or None,
            device_hostname=device_hostname or None,
            normalizedaction=normalizedaction or None,
            success=success_arg,
            group_by=group_by_list,
            limit=limit,
            extra_filter=extra_filter,
            extra_pipe=extra_pipe,
        )
        result_type = "records" if group_by_list else "auto"
        return await _run(instance, query, from_time, to_time, timeout_seconds, limit, result_type)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def query_record_failures(
        instance: str,
        from_time: str = "-24h",
        to_time: str = "now",
        group_by: str = "_sourcecategory",
        compare_to_success: bool = False,
        limit: int = 50,
        extra_filter: str = "",
        extra_pipe: str = "",
        timeout_seconds: int = 300,
    ) -> str:
        """[READ] Query the sec_record_failure partition.

        With compare_to_success=True, returns the failure rate per group
        (typically _sourcecategory) computed across the full sec_record_*
        set — the SIEM-audit one-liner for finding broken log mappings.

        Args:
            instance: Name of the registered Sumo Logic instance.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            group_by: Field to group by. Default "_sourcecategory".
            compare_to_success: If True, compute failure rate per group across
                                sec_record_* (failures / total * 100). Default False.
            limit: Max groups to return. Default 50.
            extra_filter: Raw query fragment appended to the scope line.
            extra_pipe: Raw pipe operations appended after the built-in pipes
                        and BEFORE the final `| limit`, so a `where` narrows the
                        full result set and an aggregation sees every row.
            timeout_seconds: Max seconds to wait. Default 300.
        """
        limit = _clamp_limit(limit)  # keep `| limit N` and max_results in sync
        query = build_failures_query(
            group_by=group_by,
            compare_to_success=compare_to_success,
            limit=limit,
            extra_filter=extra_filter,
            extra_pipe=extra_pipe,
        )
        return await _run(instance, query, from_time, to_time, timeout_seconds, limit, "records")

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def query_endpoint_events(
        instance: str,
        process_name: str = "",
        parent_process_name: str = "",
        commandline_contains: str = "",
        parent_commandline_contains: str = "",
        file_path: str = "",
        file_basename: str = "",
        file_hash: str = "",
        user_username: str = "",
        device_hostname: str = "",
        from_time: str = "-24h",
        to_time: str = "now",
        group_by: str = "",
        limit: int = 100,
        extra_filter: str = "",
        extra_pipe: str = "",
        timeout_seconds: int = 300,
    ) -> str:
        """[READ] Query CSE endpoint records (_index=sec_record_endpoint).

        Process tree and file activity — the EDR query surface. Field names
        use the lowercase normalized schema (baseimage, commandline,
        parentbaseimage, etc.). Commandline filters use substring match;
        process/file/hash filters are exact match.

        Note: `commandline_contains` and `parent_commandline_contains` use
        double-wildcard `matches "*X*"` which forces a full field scan on
        every record in the time range. Expect higher scanned-bytes and
        slower runs on high-volume endpoint data — prefer combining with
        a `device_hostname` or `user_username` filter when possible.

        Args:
            instance: Name of the registered Sumo Logic instance.
            process_name: Filter by baseimage (the spawned process image path/name).
            parent_process_name: Filter by parentbaseimage.
            commandline_contains: Substring match against commandline.
            parent_commandline_contains: Substring match against parentcommandline.
            file_path: Filter by file_path (exact match).
            file_basename: Filter by file_basename.
            file_hash: Filter by file_hash.
            user_username: Filter by user_username.
            device_hostname: Filter by device_hostname.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            group_by: Comma-separated fields for aggregation. Empty = raw records.
            limit: Max records/groups returned. Default 100.
            extra_filter: Raw query fragment appended to the scope line.
            extra_pipe: Raw pipe operations appended after the built-in pipes
                        and BEFORE the final `| limit`, so a `where` narrows the
                        full result set and an aggregation sees every row.
            timeout_seconds: Max seconds to wait. Default 300.
        """
        limit = _clamp_limit(limit)  # keep `| limit N` and max_results in sync
        group_by_list = [g.strip() for g in group_by.split(",") if g.strip()] or None
        query = build_endpoint_query(
            process_name=process_name or None,
            parent_process_name=parent_process_name or None,
            commandline_contains=commandline_contains or None,
            parent_commandline_contains=parent_commandline_contains or None,
            file_path=file_path or None,
            file_basename=file_basename or None,
            file_hash=file_hash or None,
            user_username=user_username or None,
            device_hostname=device_hostname or None,
            group_by=group_by_list,
            limit=limit,
            extra_filter=extra_filter,
            extra_pipe=extra_pipe,
        )
        result_type = "records" if group_by_list else "auto"
        return await _run(instance, query, from_time, to_time, timeout_seconds, limit, result_type)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def pivot_entity(
        instance: str,
        value: str,
        type: str = "",
        from_time: str = "-24h",
        to_time: str = "now",
        limit: int = 100,
        extra_pipe: str = "",
        timeout_seconds: int = 300,
    ) -> str:
        """[READ] Cross-partition entity search across sec_record_*.

        Investigation-start view. Searches the normalized fields appropriate
        for the entity type across every sec_record_* partition and returns
        a count by _view and normalizedaction — so you see which record types
        matched and what action they recorded. If type is omitted, searches
        all known entity fields.

        Args:
            instance: Name of the registered Sumo Logic instance.
            value: The entity value to search for (IP, username, hostname, etc.).
            type: Entity hint — one of "ip", "user", "hostname", "domain", "hash".
                  Omit to search all entity-field families.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            limit: Max groups returned. Default 100.
            extra_pipe: Raw pipe operations appended after the breakdown and
                        BEFORE the final `| limit`.
            timeout_seconds: Max seconds to wait. Default 300.
        """
        limit = _clamp_limit(limit)  # keep `| limit N` and max_results in sync
        warning = validate_pivot_type(type)
        query = build_pivot_query(
            value=value,
            type=type or None,
            limit=limit,
            extra_pipe=extra_pipe,
        )
        return await _run(
            instance, query, from_time, to_time, timeout_seconds, limit,
            result_type="records", warning=warning,
        )
