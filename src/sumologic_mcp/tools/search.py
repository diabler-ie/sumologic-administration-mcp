"""Search tools — the highest-value abstraction in the server."""

from __future__ import annotations

import json
import logging
import re
from collections import Counter
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import run_search_job
from ..cache import search_result_response
from ..query_lint import format_lint_warning, lint_query
from ..util import format_response, tool_safe
from ..multi import multi_instance

logger = logging.getLogger(__name__)

# Matches field=value filters in the scope line (before the first pipe).
# Captures the field name so we can list suspect fields in the warning.
_FIELD_FILTER_RE = re.compile(r'(?<![_a-zA-Z])([a-zA-Z][a-zA-Z0-9_.]*)\s*=\s*(?:"[^"]*"|\S+)')

# Matches double-quoted string literals so they can be blanked out before
# pattern matching — keeps words inside phrases like "user=admin failed"
# from triggering field-filter or aggregation-operator heuristics.
_QUOTED_SPAN_RE = re.compile(r'"[^"]*"')

# Emitted when a CSE-index query scans 0 bytes. Controlled pairs (see
# docs/decisions.md § Search jobs, verified 2026-07-15) show the cause is a
# predicate Sumo cannot evaluate, silently no-op'd: the job "completes" with
# 0 results / 0 bytes instead of raising a parse/type error. Byte-identical
# queries with the valid predicate form scan and filter correctly.
_CSE_ZERO_SCAN_WARNING = (
    "0 bytes scanned on a CSE index (sec_signal/sec_record_*). This is "
    "deterministic, not transient — retrying the identical query returns "
    "the same 0. It almost always means a predicate in the query is "
    "malformed in a way Sumo silently no-ops instead of erroring. Known "
    "shapes: an unknown function (search language wants toLowerCase(); "
    "lower() is CSE rules-language only and silently kills the query), a "
    'string-compared boolean (`success = "true"` — use unquoted `= true` '
    "or bare `where success`), a wrong-case or nonexistent field name "
    "(CSE index fields are lowercase: ruleid, not ruleId), string-equality "
    "`=` on record metadata fields in a post-pipe `where` (use an inline "
    "scope filter instead), or bare keyword terms in the scope line. Fix "
    "the predicate or use the typed tools (query_records / query_signals / "
    "query_endpoint_events), which compose valid forms. Note "
    "metadata_sourcecategory does not reliably carry the raw "
    "_sourceCategory — filter by metadata_vendor/metadata_product instead."
)

# Built-in metadata fields that are always valid
_METADATA_FIELDS = frozenset({
    "_sourceCategory", "_source", "_sourceName", "_sourceHost",
    "_collector", "_index", "_view", "_raw",
})

# Aggregation operators recognized by run_aggregation's query heuristic.
# Matched as whole words (underscore counts as a word character, so
# count_distinct must be listed explicitly — \bcount\b does not match it).
_AGG_OPERATORS = (
    "count", "count_distinct", "count_frequent", "sum", "avg", "min", "max",
    "median", "stddev", "values", "first", "last", "pct", "total",
    "fillmissing", "timeslice", "group", "topk", "bottomk",
)


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def run_search(
        instance: str,
        query: str,
        from_time: str = "-24h",
        to_time: str = "now",
        timezone: str = "UTC",
        max_results: int = 500,
        timeout_seconds: int = 300,
    ) -> str:
        """[READ] Execute a Sumo Logic search query with full lifecycle management.

        Handles the entire search job lifecycle internally: creates the job,
        polls until completion, fetches all results (auto-paginating), and
        cleans up. Returns structured results in a single response.

        For queries with aggregation operators (count, sum, avg, group by, etc.),
        returns aggregated records. For raw queries, returns log messages.

        Use `_index=<partition_name>` to scope to a specific partition; call
        `list_partitions` to discover available partition names. For CSE record
        and signal queries, prefer the typed query_records / query_signals /
        query_endpoint_events / query_record_failures / pivot_entity tools,
        which encode the lowercase-field and JSON-entities gotchas.

        Args:
            instance: Name of the registered Sumo Logic instance.
            query: Sumo Logic search query string.
            from_time: Start time — relative ("-1h", "-7d") or ISO 8601. Default "-24h".
            to_time: End time — relative ("now") or ISO 8601. Default "now".
            timezone: IANA zone (e.g. "America/Chicago") that from_time/to_time
                      are interpreted in; relative values are computed in
                      it. Default "UTC".
            max_results: Maximum results to return. Default 500.
            timeout_seconds: Max seconds to wait for job completion. Default 300.
        """
        logger.info("run_search: instance=%s, query=%r, range=%s..%s", instance, query[:80], from_time, to_time)
        result = await run_search_job(
            instance_name=instance,
            query=query,
            from_time=from_time,
            to_time=to_time,
            timezone=timezone,
            timeout_seconds=timeout_seconds,
            max_results=max_results,
        )
        logger.info("run_search complete: %d results returned", result.get("returned_count", 0))

        # Lint findings are a more precise diagnosis than the generic
        # zero-scan warning below, which is skipped once a warning exists.
        lint = lint_query(query)
        if lint:
            existing = result.get("warning")
            note = format_lint_warning(lint)
            result["warning"] = f"{existing} | {note}" if existing else note

        # Warn when 0 bytes scanned — likely a pruned filter or wrong field name.
        # Skip if the client already set a warning (e.g. timeout/partial results),
        # which is the more accurate diagnosis.
        scanned = result.get("scanned_bytes", -1)
        msg_count = result.get("message_count", 0)
        if scanned == 0 and msg_count == 0 and "warning" not in result:
            scope_line = query.split("|")[0]

            if re.search(r'_index\s*=\s*sec_', scope_line):
                result["warning"] = _CSE_ZERO_SCAN_WARNING
            else:
                # Blank quoted literals first so phrases like "user=admin failed"
                # don't register as field filters.
                stripped_scope = _QUOTED_SPAN_RE.sub('""', scope_line)
                user_fields = [
                    m.group(1) for m in _FIELD_FILTER_RE.finditer(stripped_scope)
                    if m.group(1) not in _METADATA_FIELDS
                ]
                if user_fields:
                    result["warning"] = (
                        f"0 bytes scanned — the field filter(s) {user_fields} "
                        f"may not exist as indexed fields. Field names are "
                        f"case-sensitive and vary by source (e.g. 'eventID' vs "
                        f"'EventCode'). Use sample_fields to check which fields "
                        f"exist for this source category."
                    )

        # Large results are cached and profiled instead of returned inline.
        return search_result_response(result, source_label=f"search:{instance}")

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def run_aggregation(
        instance: str,
        query: str,
        from_time: str = "-24h",
        to_time: str = "now",
        timezone: str = "UTC",
        max_results: int = 500,
        timeout_seconds: int = 300,
    ) -> str:
        """[READ] Execute a Sumo Logic aggregation query.

        Like run_search, but validates that the query contains an aggregation
        operator (count, sum, avg, min, max, values, timeslice, etc.).
        Returns only aggregated records, never raw messages. Results over
        50KB are cached and profiled exactly as run_search does.

        Use `_index=<partition_name>` to scope to a specific partition; call
        `list_partitions` to discover available partition names.

        Args:
            instance: Name of the registered Sumo Logic instance.
            query: Sumo Logic query — must include an aggregation operator.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            timezone: IANA zone (e.g. "America/Chicago") that from_time/to_time
                      are interpreted in; relative values are computed in
                      it. Default "UTC".
            max_results: Maximum records to return. Default 500.
            timeout_seconds: Max seconds to wait. Default 300.
        """
        # Aggregations live in pipe segments — check only the text after the
        # first |, with quoted literals blanked so words like "min" or "last"
        # inside search phrases don't false-accept.
        _, _, pipe_text = query.partition("|")
        pipe_text = _QUOTED_SPAN_RE.sub('""', pipe_text).lower()
        has_agg = any(
            re.search(r'\b' + op + r'\b', pipe_text) for op in _AGG_OPERATORS
        )
        if not has_agg:
            return format_response(
                status="error",
                message=(
                    "Query does not appear to contain an aggregation operator "
                    "in its pipe segments. Use run_search for raw log queries, "
                    "or add an aggregation like '| count by _sourceCategory'."
                ),
            )

        logger.info("run_aggregation: instance=%s, query=%r, range=%s..%s", instance, query[:80], from_time, to_time)
        result = await run_search_job(
            instance_name=instance,
            query=query,
            from_time=from_time,
            to_time=to_time,
            timezone=timezone,
            timeout_seconds=timeout_seconds,
            max_results=max_results,
            result_type="records",
        )
        logger.info("run_aggregation complete: %d records returned", result.get("returned_count", 0))

        lint = lint_query(query)
        if lint:
            existing = result.get("warning")
            note = format_lint_warning(lint)
            result["warning"] = f"{existing} | {note}" if existing else note

        # The job matched messages but produced zero aggregation records —
        # don't silently return nothing; say why the result is empty.
        if (
            result.get("record_count", 0) == 0
            and result.get("message_count", 0) > 0
        ):
            no_records = (
                f"The query matched {result['message_count']} messages but "
                f"produced 0 aggregation records — it is likely not an "
                f"aggregation query (the operator may be misspelled or in the "
                f"wrong position). Fix the aggregation, or use run_search to "
                f"fetch the raw messages."
            )
            existing = result.get("warning")
            result["warning"] = f"{existing} | {no_records}" if existing else no_records

        # Warn on empty CSE index results (same logic as run_search).
        # Skip if the client already set a warning (e.g. timeout/partial results).
        scanned = result.get("scanned_bytes", -1)
        msg_count = result.get("message_count", 0)
        if scanned == 0 and msg_count == 0 and "warning" not in result:
            scope_line = query.split("|")[0]
            if re.search(r'_index\s*=\s*sec_', scope_line):
                result["warning"] = _CSE_ZERO_SCAN_WARNING

        return search_result_response(result, source_label=f"aggregation:{instance}")

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def count_by_source_category(
        instance: str,
        from_time: str = "-24h",
        to_time: str = "now",
        filter_query: str = "*",
    ) -> str:
        """[READ] Count log messages by source category.

        A quick-start aggregation to understand what data exists and its volume.
        Always run this first when investigating an instance.

        Args:
            instance: Name of the registered Sumo Logic instance.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            filter_query: Optional filter to narrow results (e.g. a username or keyword). Default "*".
        """
        query = f"{filter_query} | count by _sourceCategory | sort by _count desc"
        result = await run_search_job(
            instance_name=instance,
            query=query,
            from_time=from_time,
            to_time=to_time,
            result_type="records",
        )
        return search_result_response(result, source_label=f"count_by_source_category:{instance}")

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def count_by_field(
        instance: str,
        field: str,
        from_time: str = "-24h",
        to_time: str = "now",
        base_query: str = "*",
        json_field: str = "",
        limit: int = 50,
    ) -> str:
        """[READ] Count log messages grouped by any field.

        Useful for breaking down activity by Operation, UserId, IP, etc.

        Args:
            instance: Name of the registered Sumo Logic instance.
            field: The field to group by (e.g. "_sourceCategory", "Operation").
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            base_query: Base query to filter logs before aggregating. Default "*".
            json_field: If the field is inside JSON, specify the JSON path to extract
                        (e.g. "Operation"). Adds a json parse step.
            limit: Max number of groups to return. Default 50.
        """
        if json_field:
            query = (
                f"{base_query} "
                f"| json \"{json_field}\" as {field} "
                f"| count by {field} | sort by _count desc | limit {limit}"
            )
        else:
            query = f"{base_query} | count by {field} | sort by _count desc | limit {limit}"

        result = await run_search_job(
            instance_name=instance,
            query=query,
            from_time=from_time,
            to_time=to_time,
            result_type="records",
        )
        return search_result_response(result, source_label=f"count_by_field:{instance}")

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def top_errors(
        instance: str,
        from_time: str = "-24h",
        to_time: str = "now",
        limit: int = 20,
    ) -> str:
        """[READ] Find top error patterns across all source categories.

        Searches for ERROR, FATAL, and CRITICAL messages and groups by source.

        Args:
            instance: Name of the registered Sumo Logic instance.
            from_time: Start time. Default "-24h".
            to_time: End time. Default "now".
            limit: Max number of results. Default 20.
        """
        query = (
            '("ERROR" OR "FATAL" OR "CRITICAL") '
            f"| count by _sourceCategory | sort by _count desc | limit {limit}"
        )
        result = await run_search_job(
            instance_name=instance,
            query=query,
            from_time=from_time,
            to_time=to_time,
            result_type="records",
        )
        return search_result_response(result, source_label=f"top_errors:{instance}")

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def sample_fields(
        instance: str,
        source_category: str,
        from_time: str = "-24h",
        to_time: str = "now",
        sample_size: int = 20,
        filter_query: str = "*",
    ) -> str:
        """[READ] Show what fields exist in a source category, with example values.

        WHEN TO USE: Call this BEFORE writing any query against a source category
        you haven't queried before. Different source categories have different
        field names (e.g. Windows logs use "eventid" not "EventCode", Palo Alto
        uses "src_ip" not "source_ip"). This tool tells you the exact field
        names so your queries work on the first try.

        HOW IT WORKS: Fetches a small sample of raw messages, extracts every
        field name, and shows example values for each. Fields are grouped into:
        - "parsed": Fields pre-extracted by Sumo Logic's Field Extraction Rules.
          USE THESE DIRECTLY in your queries — they are indexed and fast. Do NOT
          re-extract them with "json field=_raw", as that forces slow runtime
          JSON parsing on every message.
        - "metadata": System fields common to all sources (e.g. _sourceCategory,
          _collector). Rarely needed in queries.
        - "raw": The original unparsed log message. Use "json field=_raw" ONLY
          for fields that do NOT appear in the "parsed" category.

        Args:
            instance: Name of the registered Sumo Logic instance.
            source_category: The source category to sample (e.g. "/prod/servers/windows").
            from_time: Start time. Default "-24h". Use "-30d" for infrequent sources.
            to_time: End time. Default "now".
            sample_size: Number of messages to sample (1-50). Default 20.
            filter_query: Optional filter to narrow the sample (e.g. a keyword). Default "*".
        """
        sample_size = max(1, min(sample_size, 50))
        query = f'_sourceCategory="{source_category}" {filter_query}'

        result = await run_search_job(
            instance_name=instance,
            query=query,
            from_time=from_time,
            to_time=to_time,
            max_results=sample_size,
            result_type="messages",
        )

        if result.get("status") == "error":
            # A rejected query (unknown function, backend pendingErrors) or a
            # cancelled job comes back as an error envelope with no results.
            # Reporting that as "No messages found — widen the range" sends
            # the caller off to retry a query the backend never ran.
            return format_response(
                status="error",
                message=result.get("message", "search job failed"),
                data={"query": query},
            )

        messages = result.get("results", [])
        job_warning = result.get("warning")
        if not messages:
            extra: dict[str, Any] = {}
            if job_warning:
                # A timeout/force-pause means the empty result may be partial —
                # don't present it as a confirmed absence of data.
                extra["warning"] = job_warning
            return format_response(
                status="success",
                message=f"No messages found for _sourceCategory=\"{source_category}\" in the given time range. Try widening from_time (e.g. \"-30d\").",
                data={"fields": [], "sample_count": 0},
                **extra,
            )

        # Collect field stats across all sampled messages
        field_occurrences: Counter[str] = Counter()
        field_examples: dict[str, list[str]] = {}
        max_examples = 3

        for msg in messages:
            for key, value in msg.items():
                field_occurrences[key] += 1
                if key not in field_examples:
                    field_examples[key] = []
                str_val = str(value).strip() if value else ""
                if (
                    str_val
                    and str_val not in field_examples[key]
                    and len(field_examples[key]) < max_examples
                    and len(str_val) <= 200
                ):
                    field_examples[key].append(str_val)

        # Classify fields
        meta_prefixes = ("_source", "_collector", "_message", "_block",
                         "_receipt", "_format", "_view", "_org", "_size",
                         "_search", "_siem", "_loglevel", "_parser")
        fields_out = []
        for field_name, count in field_occurrences.most_common():
            if field_name == "_raw":
                category = "raw"
            elif field_name.startswith(meta_prefixes):
                category = "metadata"
            else:
                category = "parsed"

            fields_out.append({
                "field": field_name,
                "category": category,
                "present_in": f"{count}/{len(messages)}",
                "examples": field_examples.get(field_name, []),
            })

        # Sort: parsed first, then metadata, then raw
        category_order = {"parsed": 0, "metadata": 1, "raw": 2}
        fields_out.sort(key=lambda f: (category_order.get(f["category"], 9), f["field"]))

        extra = {"warning": job_warning} if job_warning else {}
        return format_response(
            status="success",
            data={
                "source_category": source_category,
                "sample_count": len(messages),
                "total_available": result.get("message_count", 0),
                "field_count": len(fields_out),
                "fields": fields_out,
            },
            message=f"Found {len(fields_out)} fields across {len(messages)} sampled messages.",
            **extra,
        )
