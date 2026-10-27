"""Collector management tools."""

from __future__ import annotations

import json
import logging
import time
from typing import Any
from urllib.parse import quote

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_offset
from ..cache import store_and_profile
from ..util import fanout_requires, format_response, parse_bool_arg, tool_safe, write_tool
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, identity_drift_error, label_fetcher,
    MAX_IDENTITY_LOOKUPS,
)
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)

# Canonical values for the /v1/collectors `filter` query param, keyed by
# lowercased caller input. Validated client-side because the upstream API
# silently ignores unknown filter values and returns the full set (verified
# live 2026-07-15: ?filter=bogus behaves like no filter at all).
_COLLECTOR_TYPE_FILTERS = {
    "hosted": "Hosted",
    "installed": "Installed",
    "hosted+installed": "Hosted+Installed",
}

# Processing-rule (source `filters`) validation for update_source, keyed by
# lowercased caller input. Validated client-side because the Collector API's
# own validation is inconsistent (verified 2026-06-17 while patching the
# Anthropic compliance source): names >32 chars are rejected with an opaque
# error, and structurally wrong rules can be accepted and silently no-op.
_PROCESSING_RULE_TYPES = {
    "exclude": "Exclude",
    "include": "Include",
    "hash": "Hash",
    "mask": "Mask",
    "forward": "Forward",
}
_PROCESSING_RULE_NAME_MAX = 32

# Cap on (collector ids x target instances) for one delete_collectors_batch
# card — the shared bound from multi.py.
_BATCH_DELETE_MAX_LOOKUPS = MAX_IDENTITY_LOOKUPS
_PROCESSING_RULE_KEYS = {"name", "filterType", "regexp", "mask"}

# Perl/Java regex constructs RE2 lacks, checked longest-first at each
# unescaped "(". Collector-side processing rules require RE2 syntax
# (https://github.com/google/re2/wiki/Syntax). The Collector API stores
# non-RE2 patterns without any validation error (verified live 2026-07-29:
# a lookahead-based Exclude rule was accepted, persisted, and echoed back),
# and a rule whose regex RE2 cannot compile never matches anything — a
# silent no-op with no health event on the source or collector.
_RE2_INCOMPATIBLE_GROUPS = (
    ("(?<=", "lookbehind '(?<='"),
    ("(?<!", "negative lookbehind '(?<!'"),
    ("(?P=", "named backreference '(?P='"),
    ("(?=", "lookahead '(?='"),
    ("(?!", "negative lookahead '(?!'"),
    ("(?>", "atomic group '(?>'"),
    ("(?(", "conditional '(?('"),
)


def _re2_incompatible(regexp: str) -> str | None:
    """Return a description of the first RE2-incompatible construct, or None.

    Only inspects unescaped constructs: a "(" or "\\" preceded by an odd
    number of backslashes is literal and ignored.
    """

    def _active(i: int) -> bool:
        backslashes = 0
        j = i - 1
        while j >= 0 and regexp[j] == "\\":
            backslashes += 1
            j -= 1
        return backslashes % 2 == 0

    for i, ch in enumerate(regexp):
        if ch == "(" and _active(i):
            rest = regexp[i:]
            for token, desc in _RE2_INCOMPATIBLE_GROUPS:
                if rest.startswith(token):
                    return desc
        elif (
            ch == "\\"
            and _active(i)
            and i + 1 < len(regexp)
            and regexp[i + 1].isdigit()
            and regexp[i + 1] != "0"
        ):
            return f"backreference '\\{regexp[i + 1]}'"
    return None


def _masked_secret_paths(value: Any, prefix: str = "") -> list[str]:
    """Return dotted paths of every string in ``value`` that is a redaction mask.

    GET on a Universal/C2C source returns stored secrets (``authKeyValue``,
    ``api_secret``, ``access_policy_key``, ...) as a run of asterisks. A PUT
    that echoes the mask overwrites the real secret and breaks the source's
    auth, so the caller must refuse to write a config that still carries one.
    """
    found: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            found.extend(_masked_secret_paths(v, f"{prefix}.{k}" if prefix else str(k)))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            found.extend(_masked_secret_paths(v, f"{prefix}[{i}]"))
    elif isinstance(value, str) and len(value) >= 4 and set(value) == {"*"}:
        found.append(prefix)
    return found


def _parse_processing_rules(raw: str) -> list[dict[str, Any]]:
    """Parse and validate the update_source `filters` parameter.

    Returns the canonical filters array ('CLEAR' -> []). Raises ValueError
    with a legible message on any structural problem so nothing reaches the
    API that could silently no-op.
    """
    if raw.strip().upper() == "CLEAR":
        return []
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ValueError(f"Invalid JSON in filters parameter: {e}")
    if not isinstance(parsed, list):
        raise ValueError(
            "filters must be a JSON array of processing-rule objects, or 'CLEAR'."
        )
    rules: list[dict[str, Any]] = []
    for i, rule in enumerate(parsed):
        if not isinstance(rule, dict):
            raise ValueError(f"filters[{i}] is not an object.")
        unknown = set(rule) - _PROCESSING_RULE_KEYS
        if unknown:
            raise ValueError(
                f"filters[{i}] has unknown key(s) {sorted(unknown)}. "
                "Allowed keys: name, filterType, regexp, mask."
            )
        name = rule.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"filters[{i}].name is required (non-empty string).")
        if len(name) > _PROCESSING_RULE_NAME_MAX:
            raise ValueError(
                f"filters[{i}].name is {len(name)} chars; the Collector API "
                f"rejects names longer than {_PROCESSING_RULE_NAME_MAX}."
            )
        ftype_raw = rule.get("filterType")
        if not isinstance(ftype_raw, str) or ftype_raw.lower() not in _PROCESSING_RULE_TYPES:
            raise ValueError(
                f"filters[{i}].filterType must be one of "
                f"{sorted(_PROCESSING_RULE_TYPES.values())}."
            )
        ftype = _PROCESSING_RULE_TYPES[ftype_raw.lower()]
        regexp = rule.get("regexp")
        if not isinstance(regexp, str) or not regexp:
            raise ValueError(f"filters[{i}].regexp is required (non-empty string).")
        problem = _re2_incompatible(regexp)
        if problem:
            raise ValueError(
                f"filters[{i}].regexp uses {problem}, which RE2 does not "
                "support. Collector processing rules require RE2-compliant "
                "regexes; the API stores non-RE2 patterns without error and "
                "the collector then silently never matches them. Rewrite "
                "with ordered '.*A.*B.*' matching (alternate both orders "
                "with | if field order varies)."
            )
        canonical: dict[str, Any] = {"name": name, "filterType": ftype, "regexp": regexp}
        if ftype == "Mask":
            mask = rule.get("mask")
            if not isinstance(mask, str) or not mask:
                raise ValueError(f"filters[{i}].mask is required for Mask rules.")
            canonical["mask"] = mask
        elif "mask" in rule:
            raise ValueError(
                f"filters[{i}].mask is only valid on Mask rules (filterType is {ftype})."
            )
        rules.append(canonical)
    return rules


async def _resolve_collector(
    instance: str, collector_id: int, collector_name: str,
) -> tuple[int, str]:
    """Resolve the target collector on THIS instance; returns (id, name).

    Collector IDs are per-instance, so a fan-out must be driven by
    ``collector_name`` (resolved via /v1/collectors/name/{name} on each
    target). A single-instance call may pass either. Raises when neither is
    given, when the name is unknown here, or when both are given and they
    disagree.
    """
    if collector_name:
        data = await request_json(
            instance, "GET", f"/v1/collectors/name/{quote(collector_name, safe='')}",
        )
        c = data.get("collector", {})
        resolved = int(c.get("id") or 0)
        if not resolved:
            raise RuntimeError(f"collector named {collector_name!r} was not found on '{instance}'")
        if collector_id and resolved != collector_id:
            raise RuntimeError(
                f"collector_name {collector_name!r} is collector {resolved} on "
                f"'{instance}', not collector_id {collector_id} — pass one or the other"
            )
        return resolved, str(c.get("name", collector_name))
    if not collector_id:
        raise ValueError(
            "Provide collector_id (single instance) or collector_name (required "
            "for instances= fan-outs — collector IDs are per-instance)."
        )
    data = await request_json(instance, "GET", f"/v1/collectors/{collector_id}")
    return collector_id, str(data.get("collector", {}).get("name", ""))


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_collectors(
        instance: str,
        max_results: int = 10000,
        collector_type: str = "",
    ) -> str:
        """[READ] List all traditional (Hosted + Installed) collectors.

        Auto-paginates to return the complete set. Reports online/offline counts.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max collectors to return. Default 10000.
            collector_type: Optional server-side filter — "Hosted", "Installed",
                or "Hosted+Installed" (case-insensitive). Empty returns all.
                Note: in returned items, Installed collectors have
                collectorType "Installable" (differs from the filter spelling).
        """
        path = "/v1/collectors"
        if collector_type:
            canonical = _COLLECTOR_TYPE_FILTERS.get(collector_type.strip().lower())
            if canonical is None:
                return format_response(
                    status="error",
                    message=(
                        f"collector_type {collector_type!r} is not one of "
                        f"'Hosted', 'Installed', 'Hosted+Installed'. Rejected "
                        f"client-side because the upstream API silently ignores "
                        f"unknown filter values and would return the full set."
                    ),
                )
            path += f"?filter={quote(canonical, safe='')}"
        logger.info("list_collectors: instance=%s, filter=%s", instance, collector_type or "all")
        result = await paginate_offset(
            instance, "GET", path,
            items_key="collectors", page_size=1000, max_items=max_results,
        )
        collectors = result.items

        online = sum(1 for c in collectors if c.get("alive", False))
        offline = len(collectors) - online

        logger.info("list_collectors: %d total (%d online, %d offline)", len(collectors), online, offline)
        return store_and_profile(
            collectors, f"collectors:{instance}", truncated=result.truncated,
            extra={"summary": {
                "total": len(collectors),
                "online": online,
                "offline": offline,
            }},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_collector(instance: str, collector_id: int) -> str:
        """[READ] Get detailed info for a specific traditional collector.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The collector's numeric ID.
        """
        data = await request_json(instance, "GET", f"/v1/collectors/{collector_id}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_sources(
        instance: str,
        collector_id: int,
        max_results: int = 1000,
    ) -> str:
        """[READ] List all sources for a given collector.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The collector's numeric ID.
            max_results: Max sources to return. Default 1000.
        """
        result = await paginate_offset(
            instance, "GET", f"/v1/collectors/{collector_id}/sources",
            items_key="sources", max_items=max_results,
        )
        sources = result.items
        return format_response(data={"sources": sources, "count": len(sources), "truncated": result.truncated})

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_otel_collectors(
        instance: str,
        alive_only: bool = False,
        max_results: int = 500,
    ) -> str:
        """[READ] List OpenTelemetry (OTEL) collectors.

        OTEL collectors use a separate API from traditional collectors.

        Args:
            instance: Name of the registered Sumo Logic instance.
            alive_only: If true, only return online collectors. Default false.
            max_results: Max collectors to return. Default 500.
        """
        count_data = await request_json(instance, "GET", "/v1/otCollectors/totalCount")
        total = count_data.get("totalCount", 0)

        # Fetch collectors via POST with filters
        body: dict = {"limit": min(max_results, 100), "offset": 0}
        if alive_only:
            body["filters"] = {"alive": True}

        all_collectors: list = []
        last_page_full = False
        # /totalCount is unfiltered, so it only bounds the fetch when no
        # filter is applied.
        cap = max_results if alive_only else min(max_results, total)
        while len(all_collectors) < cap:
            body["offset"] = len(all_collectors)
            body["limit"] = min(100, max_results - len(all_collectors))
            data = await request_json(instance, "POST", "/v1/otCollectors", json=body)
            page = data.get("data", [])
            if not page:
                last_page_full = False
                break
            all_collectors.extend(page)
            last_page_full = len(page) >= body["limit"]
            if not last_page_full:
                break

        if alive_only:
            # The filtered total is unknown; infer truncation from hitting the
            # cap with the final page still full.
            truncated = last_page_full and len(all_collectors) >= max_results
        else:
            truncated = len(all_collectors) < total
        online = sum(1 for c in all_collectors if c.get("alive", False))
        return store_and_profile(
            all_collectors, f"otel_collectors:{instance}", truncated=truncated,
            extra={"summary": {
                "total_in_account": total,
                "returned": len(all_collectors),
                "online": online,
                "offline": len(all_collectors) - online,
            }},
        )

    # --- Additional Collector Lookups ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_collector_by_name(instance: str, name: str) -> str:
        """[READ] Look up a collector by its exact name.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Exact collector name (case-sensitive).
        """
        # Collector names may contain spaces, '?', or '/' — encode the whole
        # segment so they can't break the request path.
        data = await request_json(instance, "GET", f"/v1/collectors/name/{quote(name, safe='')}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_offline_collectors(
        instance: str,
        alive_before_days: int = 100,
        max_results: int = 500,
    ) -> str:
        """[READ] List Installed Collectors last seen alive before a given number of days.

        Useful for identifying stale collectors that may need cleanup.

        Args:
            instance: Name of the registered Sumo Logic instance.
            alive_before_days: Only return collectors not seen for this many days. Min 1, default 100.
            max_results: Max collectors to return. Default 500.
        """
        logger.info("list_offline_collectors: instance=%s, alive_before_days=%d", instance, alive_before_days)
        result = await paginate_offset(
            instance, "GET",
            f"/v1/collectors/offline?aliveBeforeDays={max(1, alive_before_days)}",
            items_key="collectors", page_size=1000, max_items=max_results,
        )
        collectors = result.items
        logger.info("list_offline_collectors: %d collectors offline >%d days", len(collectors), alive_before_days)
        return store_and_profile(
            collectors, f"offline_collectors:{instance}", truncated=result.truncated,
            extra={"summary": {
                "total": len(collectors),
                "alive_before_days": alive_before_days,
            }},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_collectors_overview(instance: str) -> str:
        """[READ] Get summary counts and health data for all collector types.

        Returns aggregate counts of Installed, Hosted, and OpenTelemetry collectors
        along with health information. Useful for a quick fleet status check.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        data = await request_json(instance, "GET", "/v1/collectors/overview")
        return format_response(data=data)
    # --- Collector Upgrade / Downgrade ---

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_upgrade_targets(instance: str) -> str:
        """[READ] List available collector build versions for upgrade/downgrade.

        Returns all available versions with an indicator of which is the latest.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        data = await request_json(instance, "GET", "/v1/collectors/upgrades/targets")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_upgradable_collectors(
        instance: str,
        to_version: str = "",
        max_results: int = 10000,
    ) -> str:
        """[READ] List collectors eligible for upgrade to a specific version.

        If to_version is omitted, returns collectors upgradable to the latest version.

        Args:
            instance: Name of the registered Sumo Logic instance.
            to_version: Target version to check eligibility for. Default: latest.
            max_results: Max collectors to return. Default 10000.
        """
        logger.info("list_upgradable_collectors: instance=%s, to_version=%r", instance, to_version)
        path = "/v1/collectors/upgrades/collectors"
        if to_version:
            path += f"?toVersion={to_version}"
        result = await paginate_offset(
            instance, "GET", path,
            items_key="collectors", page_size=1000, max_items=max_results,
        )
        collectors = result.items
        logger.info("list_upgradable_collectors: %d collectors eligible", len(collectors))
        return store_and_profile(
            collectors, f"upgradable_collectors:{instance}", truncated=result.truncated,
            extra={"summary": {
                "total": len(collectors),
                "to_version": to_version or "latest",
            }},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @fanout_requires("collector_name", forbid=("collector_id",))
    @write_tool
    async def upgrade_collector(
        instance: str,
        collector_id: int = 0,
        to_version: str = "",
        collector_name: str = "",
    ) -> str:
        """[WRITE] Trigger a collector upgrade (or downgrade) to a specific version. Requires confirmation before execution.

        Returns a task ID that can be checked with get_upgrade_task_status.
        Tasks auto-fail after 30 minutes. Omit to_version to upgrade to the
        latest available version.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The collector's numeric ID.
            collector_name: Collector name, resolved on each target via
                GET /v1/collectors/name/{name}. REQUIRED with instances= —
                collector IDs are per-instance, so a bare ID would address a
                different collector in every org. Pass collector_id OR
                collector_name.
            to_version: Target build version (e.g. "19.152-1"). Default: latest.
        """
        collector_id, collector_label = await _resolve_collector(instance, collector_id, collector_name)
        logger.info("upgrade_collector: instance=%s, collector=%d (%s), to_version=%r", instance, collector_id, collector_label, to_version)
        body: dict[str, Any] = {"collectorId": collector_id}
        if to_version:
            body["toVersion"] = to_version

        resp = await request(
            instance, "POST", "/v1/collectors/upgrades",
            json=body,
        )
        ensure_success(resp)
        data = resp.json()
        task_id = data.get("id", "unknown")
        logger.info("upgrade_collector: task created id=%s for collector %d", task_id, collector_id)
        return format_response(
            data=data,
            message=(
                f"Upgrade task {task_id} created for collector '{collector_label}' ({collector_id}). "
                f"Use get_upgrade_task_status(upgrade_task_id={task_id}) to monitor progress."
            ),
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_upgrade_task_status(
        instance: str,
        upgrade_task_id: int,
    ) -> str:
        """[READ] Check the status of a collector upgrade/downgrade task.

        Status codes: 0=not started, 1=pending, 2=succeeded, 3=failed, 6=progressing.
        Tasks auto-fail after 30 minutes.

        Args:
            instance: Name of the registered Sumo Logic instance.
            upgrade_task_id: The task ID returned by upgrade_collector.
        """
        data = await request_json(instance, "GET", f"/v1/collectors/upgrades/{upgrade_task_id}")
        upgrade = data.get("upgrade", data)
        status_code = upgrade.get("status")
        status_labels = {0: "not started", 1: "pending", 2: "succeeded", 3: "failed", 6: "progressing"}
        status_label = status_labels.get(status_code, f"unknown ({status_code})")
        return format_response(
            data=data,
            message=f"Upgrade task {upgrade_task_id}: {status_label}",
        )

    # --- Collector & Source Creation ---

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_hosted_collector(
        instance: str,
        name: str,
        description: str = "",
        category: str = "",
    ) -> str:
        """[WRITE] Create a Hosted Collector. Requires confirmation before execution.

        Hosted Collectors receive data via Sources like HTTP, Cloud Syslog, etc.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the hosted collector.
            description: Description. Optional.
            category: Default source category. Optional.
        """
        logger.info("create_hosted_collector: instance=%s, name=%r", instance, name)
        collector_def: dict[str, Any] = {
            "collectorType": "Hosted",
            "name": name,
        }
        if description:
            collector_def["description"] = description
        if category:
            collector_def["category"] = category
        resp = await request(
            instance, "POST", "/v1/collectors",
            json={"collector": collector_def},
        )
        ensure_success(resp)
        data = resp.json()
        collector_id = data.get("collector", {}).get("id", "unknown")
        logger.info("Hosted collector %r created (id=%s)", name, collector_id)
        return format_response(data=data, message=f"Hosted collector '{name}' created (id={collector_id}).")

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @fanout_requires("collector_name", forbid=("collector_id",))
    @write_tool
    async def create_http_source(
        instance: str,
        name: str,
        source_category: str,
        collector_id: int = 0,
        collector_name: str = "",
        description: str = "",
        message_per_request: bool = False,
    ) -> str:
        """[WRITE] Create an HTTP Logs & Metrics source on a Hosted Collector.

        Returns the HTTP source URL that can be used to send data to Sumo Logic.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The hosted collector's numeric ID.
            collector_name: Collector name, resolved on each target via
                GET /v1/collectors/name/{name}. REQUIRED with instances= —
                collector IDs are per-instance, so a bare ID would address a
                different collector in every org. Pass collector_id OR
                collector_name.
            name: Name for the HTTP source.
            source_category: Source category (e.g. "/custom/impossible_travel").
            description: Description. Optional.
            message_per_request: If true, treats each HTTP request as one message.
                                 Default false.
        """
        logger.info("create_http_source: instance=%s, collector=%d, name=%r", instance, collector_id, name)
        source_def: dict[str, Any] = {
            "sourceType": "HTTP",
            "name": name,
            "category": source_category,
            "messagePerRequest": message_per_request,
        }
        if message_per_request:
            # The API defaults multilineProcessingEnabled=true and rejects the
            # pair messagePerRequest=true + multiline=true with a 400.
            source_def["multilineProcessingEnabled"] = False
        if description:
            source_def["description"] = description
        collector_id, collector_label = await _resolve_collector(instance, collector_id, collector_name)
        resp = await request(
            instance, "POST", f"/v1/collectors/{collector_id}/sources",
            json={"source": source_def},
        )
        ensure_success(resp)
        data = resp.json()
        source = data.get("source", {})
        source_url = source.get("url", "not available")
        logger.info("HTTP source %r created on collector %d, url=%s", name, collector_id, source_url)
        return format_response(
            data=data,
            message=f"HTTP source '{name}' created on collector '{collector_label}' ({collector_id}). Endpoint URL: {source_url}",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @fanout_requires("collector_name", forbid=("collector_id",))
    @write_tool
    async def create_local_windows_event_log_source(
        instance: str,
        name: str,
        source_category: str,
        collector_id: int = 0,
        collector_name: str = "",
        log_names: str = "Security,Application,System",
        allowlist: str = "",
        denylist: str = "",
        description: str = "",
        collect_historical: bool = False,
        multiline_processing_enabled: bool = False,
        use_autoline_matching: bool = False,
    ) -> str:
        """[WRITE] Create a Local Windows Event Log source on an Installed Collector.

        Collects Windows Event Logs directly from the server where the collector
        is installed. This is the standard source type for monitoring Windows
        servers.

        By default, only collects events generated after source creation. Set
        collect_historical=true to also ingest older events from the log.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The installed collector's numeric ID.
            collector_name: Collector name, resolved on each target via
                GET /v1/collectors/name/{name}. REQUIRED with instances= —
                collector IDs are per-instance, so a bare ID would address a
                different collector in every org. Pass collector_id OR
                collector_name.
            name: Name for the source (e.g. "Windows Event Logs").
            source_category: Source category (e.g. "/prod/servers/windows").
            log_names: Comma-separated Windows event log channels to collect.
                       Default "Security,Application,System".
            allowlist: Comma-separated event IDs to include. Empty means all events.
            denylist: Comma-separated event IDs to exclude. Empty means none.
            description: Description. Optional.
            collect_historical: If true, ingest all existing events. If false
                (default), only collect events generated after source creation.
            multiline_processing_enabled: Enable multiline message stitching.
                Default false — each Windows event is already a single record,
                so multiline processing adds no value and can mis-stitch events.
            use_autoline_matching: Enable automatic multiline boundary detection.
                Default false — same rationale as multiline_processing_enabled.
        """
        logger.info(
            "create_local_windows_event_log_source: instance=%s, collector=%d, name=%r",
            instance, collector_id, name,
        )
        source_def: dict[str, Any] = {
            "sourceType": "LocalWindowsEventLog",
            "name": name,
            "category": source_category,
            "logNames": [ln.strip() for ln in log_names.split(",")],
            "renderMessages": False,
            "eventFormat": 1,
            "eventMessage": 1,
            "sidStyle": 2,
            "multilineProcessingEnabled": multiline_processing_enabled,
            "useAutolineMatching": use_autoline_matching,
        }
        if not collect_historical:
            source_def["cutoffTimestamp"] = int(time.time() * 1000)
        if allowlist:
            source_def["allowlist"] = allowlist
        if denylist:
            source_def["denylist"] = denylist
        if description:
            source_def["description"] = description
        collector_id, collector_label = await _resolve_collector(instance, collector_id, collector_name)
        resp = await request(
            instance, "POST", f"/v1/collectors/{collector_id}/sources",
            json={"source": source_def},
        )
        ensure_success(resp)
        data = resp.json()
        source = data.get("source", {})
        source_id = source.get("id", "unknown")
        logger.info(
            "Local Windows Event Log source %r created on collector %d (source_id=%s)",
            name, collector_id, source_id,
        )
        return format_response(
            data=data,
            message=f"Local Windows Event Log source '{name}' created (id={source_id}) on collector '{collector_label}' ({collector_id}).",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @fanout_requires("collector_name", forbid=("collector_id",))
    @write_tool
    async def create_active_directory_source(
        instance: str,
        collector_id: int = 0,
        collector_name: str = "",
        name: str = "AD",
        source_category: str = "/ad",
        interval_seconds: int = 86400,
        siem_data_type: str = "Inventory",
        description: str = "",
    ) -> str:
        """[WRITE] Create an Active Directory (LDAP) Inventory source on an Installed Collector.

        Deploys a Windows Active Directory Inventory source (sourceType=ActiveDirectory)
        onto a collector running on a Domain Controller (or domain-joined member server).
        The source performs periodic LDAP dumps of the AD directory — users, computers,
        groups, OUs — as JSON, feeding CSE's inventory pipeline so user and computer
        entities are enriched with AD attributes (department, group membership, OU, OS
        version, account status).

        IMPORTANT: the source-level field _siemDataType=Inventory is REQUIRED and is set
        by this tool. The collector auto-sets _siemforward/_siemvendor/_siemproduct/
        _siemformat, but NOT _siemDataType — without it the LDAP dumps are not routed
        into CSE's inventory pipeline.

        The target collector MUST be an Installed Collector on a Domain Controller or a
        domain-joined member server (the LDAP bind runs in the host's machine context).
        Defaults mirror the reference AD source deployed fleet-wide (name "AD",
        category "/ad", 24h interval).

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The installed collector's numeric ID (must be on a DC / domain member).
            collector_name: Collector name, resolved on each target via
                GET /v1/collectors/name/{name}. REQUIRED with instances= —
                collector IDs are per-instance, so a bare ID would address a
                different collector in every org. Pass collector_id OR
                collector_name.
            name: Name for the source. Default "AD".
            source_category: Source category. Default "/ad".
            interval_seconds: LDAP dump interval in seconds. Default 86400 (24h).
            siem_data_type: Value for the _siemDataType source field. Default "Inventory".
            description: Description. Optional.
        """
        logger.info(
            "create_active_directory_source: instance=%s, collector=%d, name=%r",
            instance, collector_id, name,
        )
        source_def: dict[str, Any] = {
            "sourceType": "ActiveDirectory",
            "name": name,
            "category": source_category,
            "interval": interval_seconds,
            "fields": {"_siemDataType": siem_data_type},
            "automaticDateParsing": True,
            "multilineProcessingEnabled": False,
            "useAutolineMatching": False,
            "forceTimeZone": False,
            "hashAlgorithm": "MD5",
        }
        if description:
            source_def["description"] = description
        collector_id, collector_label = await _resolve_collector(instance, collector_id, collector_name)
        resp = await request(
            instance, "POST", f"/v1/collectors/{collector_id}/sources",
            json={"source": source_def},
        )
        ensure_success(resp)
        data = resp.json()
        source = data.get("source", {})
        source_id = source.get("id", "unknown")
        logger.info(
            "Active Directory source %r created on collector %d (source_id=%s)",
            name, collector_id, source_id,
        )
        return format_response(
            data=data,
            message=(
                f"Active Directory Inventory source '{name}' created "
                f"(id={source_id}, _siemDataType={siem_data_type}) on collector "
                f"'{collector_label}' ({collector_id})."
            ),
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @fanout_requires("collector_name", forbid=("collector_id",))
    @write_tool
    async def create_local_file_source(
        instance: str,
        name: str,
        source_category: str,
        path_expression: str,
        collector_id: int = 0,
        collector_name: str = "",
        description: str = "",
        multiline: bool = True,
        denylist: str = "",
        collect_historical: bool = False,
        default_date_formats: str = "",
        use_autoline_matching: bool | None = None,
        manual_prefix_regexp: str = "",
    ) -> str:
        """[WRITE] Create a Local File source on an Installed Collector.

        Monitors local log files on the server where the collector is installed.
        Use this to collect application logs, collector logs, or any text-based
        log files.

        By default, only collects log lines written after source creation. Set
        collect_historical=true to also ingest older contents of matched files.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The installed collector's numeric ID.
            collector_name: Collector name, resolved on each target via
                GET /v1/collectors/name/{name}. REQUIRED with instances= —
                collector IDs are per-instance, so a bare ID would address a
                different collector in every org. Pass collector_id OR
                collector_name.
            name: Name for the source (e.g. "Collector Logs").
            source_category: Source category (e.g. "/prod/collector/logs").
            path_expression: File path or glob pattern to monitor
                             (e.g. "C:\\Program Files\\Sumo Logic Collector\\logs\\collector.log*").
            description: Description. Optional.
            multiline: Enable multiline processing. Default true.
            denylist: Comma-separated file path exclusion patterns. Optional.
            collect_historical: If true, ingest all existing file contents. If
                false (default), only collect lines written after source creation.
            default_date_formats: JSON array of timestamp format objects
                       (e.g. '[{"format": "dd.MM.yyyy HH:mm:ss"}]'). See
                       update_source for full format details.
            use_autoline_matching: Override auto multiline detection. Default
                       follows multiline param. Set false for manual_prefix_regexp.
            manual_prefix_regexp: Regex for first line of a new message.
                       Only used when use_autoline_matching is false.
        """
        logger.info(
            "create_local_file_source: instance=%s, collector=%d, name=%r, path=%r",
            instance, collector_id, name, path_expression,
        )
        source_def: dict[str, Any] = {
            "sourceType": "LocalFile",
            "name": name,
            "category": source_category,
            "pathExpression": path_expression,
            "multilineProcessingEnabled": multiline,
            "useAutolineMatching": multiline if use_autoline_matching is None else use_autoline_matching,
        }
        if not collect_historical:
            source_def["cutoffTimestamp"] = int(time.time() * 1000)
        if description:
            source_def["description"] = description
        if denylist:
            source_def["denylist"] = [d.strip() for d in denylist.split(",")]
        if default_date_formats:
            source_def["defaultDateFormats"] = json.loads(default_date_formats)
        if manual_prefix_regexp:
            source_def["manualPrefixRegexp"] = manual_prefix_regexp
        collector_id, collector_label = await _resolve_collector(instance, collector_id, collector_name)
        resp = await request(
            instance, "POST", f"/v1/collectors/{collector_id}/sources",
            json={"source": source_def},
        )
        ensure_success(resp)
        data = resp.json()
        source = data.get("source", {})
        source_id = source.get("id", "unknown")
        logger.info(
            "Local file source %r created on collector %d (source_id=%s)",
            name, collector_id, source_id,
        )
        return format_response(
            data=data,
            message=f"Local file source '{name}' created (id={source_id}) on collector '{collector_label}' ({collector_id}), monitoring: {path_expression}",
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @fanout_requires("collector_name", forbid=("collector_id",))
    @write_tool
    async def create_script_action_source(
        instance: str,
        name: str,
        commands: str,
        script_file: str,
        collector_id: int = 0,
        collector_name: str = "",
        description: str = "",
        timeout: int = 180000,
    ) -> str:
        """[WRITE] Create a Script Action (Alert) source on an Installed Collector.

        Script Action sources let a scheduled search trigger a local script on
        the collector when an alert condition is met. The collector runs:
        commands[0] <scriptFile> <alertFile>

        Alert sources do NOT have a source category. Script stdout is captured
        under the source name and searchable via _source="<name>".

        Prerequisites:
        - enableActionSource=true in the collector's user.properties
        - Collector restarted after adding the property

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The installed collector's numeric ID.
            collector_name: Collector name, resolved on each target via
                GET /v1/collectors/name/{name}. REQUIRED with instances= —
                collector IDs are per-instance, so a bare ID would address a
                different collector in every org. Pass collector_id OR
                collector_name.
            name: Name for the source (e.g. "Disable Honeypot Account").
            commands: Executable path ONLY — no arguments. The collector passes
                      this to Java ProcessBuilder as the program name.
                      Example: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
            script_file: Path to the script file on the collector.
                         Example: "C:\\Scripts\\DisableAdmin.ps1"
            description: Description. Optional.
            timeout: Script execution timeout in milliseconds. Default 180000 (3 min).
        """
        logger.info(
            "create_script_action_source: instance=%s, collector=%d, name=%r",
            instance, collector_id, name,
        )
        source_def: dict[str, Any] = {
            "sourceType": "Alert",
            "name": name,
            "commands": [commands],
            "file": script_file,
            "automaticDateParsing": False,
            "multilineProcessingEnabled": False,
            "useAutolineMatching": False,
            "timeout": timeout,
        }
        if description:
            source_def["description"] = description
        collector_id, collector_label = await _resolve_collector(instance, collector_id, collector_name)
        resp = await request(
            instance, "POST", f"/v1/collectors/{collector_id}/sources",
            json={"source": source_def},
        )
        ensure_success(resp)
        data = resp.json()
        source = data.get("source", {})
        source_id = source.get("id", "unknown")
        logger.info(
            "Script action source %r created on collector %d (source_id=%s)",
            name, collector_id, source_id,
        )
        return format_response(
            data=data,
            message=f"Script action source '{name}' created (id={source_id}) on collector '{collector_label}' ({collector_id}). "
                    f"Executable: {commands}, Script: {script_file}. "
                    f"Ensure enableActionSource=true is in the collector's user.properties.",
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_collector(
        instance: str,
        collector_id: int,
        name: str = "",
        category: str = "",
        description: str = "",
        enable_script_action: str = "",
        time_zone: str = "",
        target_cpu: int = -1,
        host_name: str = "",
        cutoff_timestamp: int = -1,
        instances: str = "",
    ) -> str:
        """[WRITE] Update collector configuration. Requires Teams approval.

        Fetches the current config and ETag per target instance, applies
        changes, and PUTs back. Boolean fields use "true"/"false" strings
        so empty string means "no change".

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The collector's numeric ID.
            name: New collector name.
            category: New default source category.
            description: New collector description.
            enable_script_action: "true" to enable Script Action execution on
                this collector, "false" to disable. NOTE: Setting this via
                the API alone does NOT reliably enable script actions — the
                collector reads enableActionSource from its local
                user.properties file at startup, which takes precedence.
                Use this field to check the current API-side value, but
                to actually enable script actions, the user must add
                enableActionSource=true to the collector's
                config/user.properties and restart the collector service.
            time_zone: Collector time zone (e.g. "America/New_York", "UTC").
            target_cpu: Target CPU utilisation percentage (e.g. 50). Use -1
                for no change.
            host_name: Override the collector's host name.
            cutoff_timestamp: Only collect data newer than this epoch millis.
                Use -1 for no change.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        try:
            script_action_arg = parse_bool_arg(enable_script_action, "enable_script_action")
        except ValueError as e:
            return format_response(status="error", message=str(e))
        # The approver must see WHAT changes, not just which collector — the
        # card used to carry only the ID (2026-09-03 review).
        changes: dict[str, Any] = {}
        for api_key, value in [
            ("name", name),
            ("category", category),
            ("description", description),
            ("timeZone", time_zone),
            ("hostName", host_name),
        ]:
            if value:
                changes[api_key] = value
        if script_action_arg is not None:
            changes["enableScriptAction"] = script_action_arg
        for api_key, value in [("targetCpu", target_cpu), ("cutoffTimestamp", cutoff_timestamp)]:
            if value != -1:
                changes[api_key] = value
        if not changes:
            return format_response(
                status="error",
                message=(
                    "No changes specified. Provide at least one of: name, category, "
                    "description, enable_script_action, time_zone, target_cpu, "
                    "host_name, cutoff_timestamp."
                ),
            )

        target_names = _resolve_targets(instance, instances)
        path = f"/v1/collectors/{collector_id}"

        # Collector IDs are per-instance: name each target's collector on the
        # card and re-check before writing (TOCTOU rule).
        fetch_name = label_fetcher(path, lambda d: d.get("collector", {}).get("name", ""))
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=f"collector {collector_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name_: str) -> dict[str, Any]:
            resp = await request(name_, "GET", path)
            ensure_success(resp)
            etag = resp.headers.get("etag", "")
            if not etag:
                raise RuntimeError("No ETag returned — cannot safely update.")
            collector_data = resp.json().get("collector", {})
            if collector_data.get("name", "") != approved_names[name_]:
                raise identity_drift_error(
                    name_, f"collector {collector_id}", collector_data.get("name", ""),
                    approved_names[name_], "update_collector",
                )
            collector_data.update(changes)

            put_resp = await request(
                name_, "PUT", path,
                json={"collector": collector_data},
                headers={"If-Match": etag},
            )
            ensure_success(put_resp)
            logger.info("Collector %d updated on %s", collector_id, name_)
            return put_resp.json()

        return await multi_instance_write(
            tool_name="update_collector",
            action_summary=f"update_collector({collector_id}) changing {sorted(changes)}",
            parameters={
                "collector_id": collector_id, "collector_names": approved_names,
                "changes": changes, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"collector_id": collector_id, "collector_names": approved_names, "changes": changes},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_source(
        instance: str,
        collector_id: int,
        source_id: int,
        fields: str = "",
        category: str = "",
        name: str = "",
        allowlist: str = "",
        denylist: str = "",
        log_names: str = "",
        automatic_date_parsing: bool | None = None,
        force_time_zone: bool | None = None,
        time_zone: str = "",
        path_expression: str = "",
        path_blacklist: str = "",
        commands: str = "",
        script_file: str = "",
        default_date_formats: str = "",
        multiline_processing_enabled: bool | None = None,
        use_autoline_matching: bool | None = None,
        manual_prefix_regexp: str = "",
        message_per_request: bool | None = None,
        filters: str = "",
        instances: str = "",
    ) -> str:
        """[WRITE] Update an existing source on a collector.

        Fetches the current source config and ETag, applies changes, and PUTs
        back. Only provided parameters are changed.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The collector's numeric ID.
            source_id: The source's numeric ID.
            fields: JSON string of metadata fields to set. Replaces the entire
                     fields dict on the source. Use '{}' to clear all fields.
                     Example: '{"_siemForward": "true"}'
            category: New source category.
            name: New source name.
            allowlist: Comma-separated event IDs to include (for Windows Event
                       Log sources). Use 'CLEAR' to remove the allowlist and
                       collect all events.
            denylist: Comma-separated event IDs to exclude (for Windows Event
                      Log sources). Use 'CLEAR' to remove the denylist.
            log_names: Comma-separated Windows event log channels to collect
                       (e.g. "Security" or "Security,Application,System").
                       Replaces the current logNames list.
            automatic_date_parsing: Enable or disable timestamp parsing. When
                       false, Sumo uses _receipttime as _messagetime instead
                       of parsing a timestamp from the log. Omit to keep current.
            force_time_zone: When true, the source's time_zone overrides any
                       timezone detected in the log. Omit to keep current.
            time_zone: IANA timezone name (e.g. "America/New_York", "UTC").
                       Applied when a log timestamp has no explicit offset, or
                       always if force_time_zone is true.
            path_expression: New file path or glob for LocalFile sources
                       (e.g. "/var/log/messages"). Replaces the current
                       pathExpression.
            path_blacklist: Path patterns to exclude for LocalFile sources.
                       Accepts a JSON array (e.g. '["/var/log/messages-*"]')
                       or a comma-separated string
                       (e.g. "/var/log/messages-*,/var/log/secure-*").
                       Replaces the source's blacklist array. Use 'CLEAR' to
                       empty the blacklist.
            commands: Executable for Script Action sources — ONLY the
                       executable path, no arguments (the whole string is
                       the program name; the collector appends the script
                       and alert file itself). Example:
                       "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
            script_file: Script file path for Script Action sources (e.g.
                       "C:\\Scripts\\DisableAdmin.ps1"). Updates the 'file'
                       field on the source.
            default_date_formats: JSON array of timestamp format objects to
                       explicitly tell Sumo how to parse timestamps. Each
                       object has "format" (Java SimpleDateFormat pattern) and
                       optionally "locator" (regex to find the timestamp in the
                       line). Replaces the source's defaultDateFormats array.
                       Use 'CLEAR' to remove and revert to auto-detection.
                       Example: '[{"format": "dd.MM.yyyy HH:mm:ss.SSS", "locator": "\\\\[\\\\d{2}\\\\.\\\\d{2}\\\\.\\\\d{4}\\\\s\\\\d{2}:\\\\d{2}:\\\\d{2}\\\\.\\\\d{3}\\\\]"}]'
            multiline_processing_enabled: Enable or disable multiline message
                       processing. When true, the collector combines multiple
                       lines into a single message based on boundary detection.
            use_autoline_matching: Enable or disable automatic multiline boundary
                       detection. Set to false to use a custom boundary regex
                       via manual_prefix_regexp instead.
            manual_prefix_regexp: Regex that matches the first line of a new
                       message. Lines not matching are joined to the previous
                       message. Only used when use_autoline_matching is false.
                       Example: "^\\[\\d{2}\\.\\d{2}\\.\\d{4}\\s\\d{2}:\\d{2}:\\d{2}"
            message_per_request: HTTP sources only. When true, each HTTP POST
                       body becomes exactly one message (use for webhook
                       senders that POST one pretty-printed JSON event per
                       request). The API rejects the pair messagePerRequest=
                       true + multilineProcessingEnabled=true, so setting this
                       true also forces multilineProcessingEnabled=false
                       (passing multiline_processing_enabled=true alongside is
                       a client-side error). Omit to keep current.
            filters: JSON array of processing rules, replacing the source's
                       ENTIRE filters array (fetch current rules first with
                       list_sources if you need to append). Use 'CLEAR' to
                       remove all rules. Each rule needs "name" (max 32
                       chars), "filterType" (Exclude, Include, Hash, Mask,
                       or Forward) and "regexp"; Mask rules also need
                       "mask". The regexp must match the ENTIRE message
                       ((?s).*...*) and be RE2 — no lookarounds or
                       backreferences; rejected client-side because the API
                       stores them and the collector then silently never
                       matches. Author it from a RAW-index sample, never
                       from CSE sec_record_* _raw (flattened keys), and
                       verify with a _receipttime-bucketed search, not CSE
                       counts — see sumo://reference/api-gotchas § Collector
                       Processing Rules. Placement for installed vs
                       Universal/C2C sources is handled automatically.
                       Example: '[{"name": "drop-c2c-self-reads",
                       "filterType": "Exclude",
                       "regexp": ".*\\"user_agent\\":\\"Sumo Logic C2C.*"}]'
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        # Pre-flight: validate JSON inputs before posting the approval card.
        try:
            new_fields = json.loads(fields) if fields else None
        except json.JSONDecodeError as e:
            return format_response(status="error", message=f"Invalid JSON in fields parameter: {e}")

        new_blacklist: list[str] | None = None
        if path_blacklist:
            if path_blacklist.upper() == "CLEAR":
                new_blacklist = []
            elif path_blacklist.strip().startswith("["):
                try:
                    parsed = json.loads(path_blacklist)
                except json.JSONDecodeError as e:
                    return format_response(status="error", message=f"Invalid JSON in path_blacklist: {e}")
                if not isinstance(parsed, list) or not all(isinstance(p, str) for p in parsed):
                    return format_response(status="error", message="path_blacklist JSON must be an array of strings.")
                new_blacklist = parsed
            else:
                new_blacklist = [p.strip() for p in path_blacklist.split(",") if p.strip()]

        new_date_formats: list[Any] | None = None
        if default_date_formats:
            if default_date_formats.upper() == "CLEAR":
                new_date_formats = []
            else:
                try:
                    parsed_dfs = json.loads(default_date_formats)
                except json.JSONDecodeError as e:
                    return format_response(status="error", message=f"Invalid JSON in default_date_formats: {e}")
                if not isinstance(parsed_dfs, list):
                    return format_response(status="error", message="default_date_formats must be a JSON array of objects.")
                new_date_formats = parsed_dfs

        new_filters: list[dict[str, Any]] | None = None
        if filters:
            try:
                new_filters = _parse_processing_rules(filters)
            except ValueError as e:
                return format_response(status="error", message=str(e))

        if message_per_request and multiline_processing_enabled:
            return format_response(
                status="error",
                message="message_per_request=true conflicts with multiline_processing_enabled=true — the API rejects the pair (a one-message request has no lines to combine). Drop one of them.",
            )

        any_change = any([
            fields, category, name, allowlist, denylist, log_names,
            automatic_date_parsing is not None, force_time_zone is not None,
            time_zone, path_expression, path_blacklist, commands, script_file,
            default_date_formats, multiline_processing_enabled is not None,
            use_autoline_matching is not None, manual_prefix_regexp,
            message_per_request is not None, filters,
        ])
        if not any_change:
            return format_response(
                status="error",
                message="No changes specified. Provide at least one of: fields, category, name, allowlist, denylist, log_names, automatic_date_parsing, force_time_zone, time_zone, path_expression, path_blacklist, commands, script_file, default_date_formats, multiline_processing_enabled, use_autoline_matching, manual_prefix_regexp, message_per_request, filters.",
            )

        # What the approver sees on the card — the raw request values, keyed
        # by parameter name (the card used to carry only the IDs).
        changes: dict[str, Any] = {
            k: v for k, v in (
                ("fields", new_fields), ("category", category), ("name", name),
                ("allowlist", allowlist), ("denylist", denylist), ("log_names", log_names),
                ("automatic_date_parsing", automatic_date_parsing),
                ("force_time_zone", force_time_zone), ("time_zone", time_zone),
                ("path_expression", path_expression), ("path_blacklist", new_blacklist),
                ("commands", commands), ("script_file", script_file),
                ("default_date_formats", new_date_formats),
                ("multiline_processing_enabled", multiline_processing_enabled),
                ("use_autoline_matching", use_autoline_matching),
                ("manual_prefix_regexp", manual_prefix_regexp),
                ("message_per_request", message_per_request), ("filters", new_filters),
            ) if v not in ("", None)
        }

        target_names = _resolve_targets(instance, instances)
        path = f"/v1/collectors/{collector_id}/sources/{source_id}"

        fetch_name = label_fetcher(path, lambda d: d.get("source", {}).get("name", ""))
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=f"source {source_id} on collector {collector_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name_: str) -> dict[str, Any]:
            resp = await request(name_, "GET", path)
            ensure_success(resp)
            etag = resp.headers.get("etag", "")
            if not etag:
                raise RuntimeError("No ETag returned by GET — cannot safely update.")
            source_data = resp.json().get("source", {})
            if source_data.get("name", "") != approved_names[name_]:
                raise identity_drift_error(
                    name_, f"source {source_id}", source_data.get("name", ""),
                    approved_names[name_], "update_source",
                )
            masked = _masked_secret_paths(source_data.get("config"), "config")
            if masked:
                # Universal/C2C: GET masks stored secrets and PUT would persist
                # the mask over the real value, breaking auth. Refuse before
                # the write (docs/decisions.md § Collectors and sources).
                raise RuntimeError(
                    f"Refusing to update source {source_id} on '{name_}': the "
                    f"fetched config carries masked secret(s) at "
                    f"{', '.join(masked)}, and a PUT would overwrite the stored "
                    f"secret with the mask. Universal/C2C sources cannot be "
                    f"edited through this tool; delete and recreate with the "
                    f"full config, or edit in the UI."
                )

            if new_fields is not None:
                source_data["fields"] = new_fields
            if category:
                source_data["category"] = category
            if name:
                source_data["name"] = name
            if allowlist:
                source_data["allowlist"] = "" if allowlist.upper() == "CLEAR" else allowlist
            if denylist:
                source_data["denylist"] = "" if denylist.upper() == "CLEAR" else denylist
            if log_names:
                source_data["logNames"] = [ln.strip() for ln in log_names.split(",")]
            if automatic_date_parsing is not None:
                source_data["automaticDateParsing"] = automatic_date_parsing
            if force_time_zone is not None:
                source_data["forceTimeZone"] = force_time_zone
            if time_zone:
                source_data["timeZone"] = time_zone
            if path_expression:
                source_data["pathExpression"] = path_expression
            if new_blacklist is not None:
                source_data["blacklist"] = new_blacklist
            if commands:
                source_data["commands"] = [commands]
            if script_file:
                source_data["file"] = script_file
            if new_date_formats is not None:
                source_data["defaultDateFormats"] = new_date_formats
            if multiline_processing_enabled is not None:
                source_data["multilineProcessingEnabled"] = multiline_processing_enabled
            if use_autoline_matching is not None:
                source_data["useAutolineMatching"] = use_autoline_matching
            if manual_prefix_regexp:
                source_data["manualPrefixRegexp"] = manual_prefix_regexp
            if message_per_request is not None:
                source_data["messagePerRequest"] = message_per_request
                if message_per_request:
                    # The API rejects messagePerRequest=true while
                    # multilineProcessingEnabled=true (conflict pre-flighted
                    # above if requested explicitly).
                    source_data["multilineProcessingEnabled"] = False
            if new_filters is not None:
                config = source_data.get("config")
                if isinstance(config, dict):
                    # Universal/C2C sources keep filters under source.config;
                    # installed-collector sources keep them at the top level.
                    config["filters"] = new_filters
                else:
                    source_data["filters"] = new_filters

            config = source_data.get("config")
            if isinstance(config, dict) and config.get("requestBody") == "":
                # GET returns requestBody:"" on GET-method Universal sources,
                # but PUT rejects the empty string (minLength) — strip it
                # before writing back or every Universal update 400s.
                del config["requestBody"]

            put_resp = await request(
                name_, "PUT", path,
                json={"source": source_data},
                headers={"If-Match": etag},
            )
            ensure_success(put_resp)
            logger.info("Source %d updated on %s", source_id, name_)
            return put_resp.json()

        return await multi_instance_write(
            tool_name="update_source",
            action_summary=(
                f"update_source(collector={collector_id}, source={source_id}) "
                f"changing {sorted(changes)}"
            ),
            parameters={
                "collector_id": collector_id, "source_id": source_id,
                "source_names": approved_names, "changes": changes,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={
                "collector_id": collector_id, "source_id": source_id,
                "source_names": approved_names, "changes": changes,
            },
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_source(
        instance: str,
        collector_id: int,
        source_id: int,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a source from a collector. Requires Teams approval.

        Permanently removes the source. Historical data already ingested is
        not affected — it remains searchable by its source category.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The collector's numeric ID.
            source_id: The source's numeric ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        target_names = _resolve_targets(instance, instances)
        path = f"/v1/collectors/{collector_id}/sources/{source_id}"

        # Identity before the card, re-check before the DELETE (TOCTOU rule):
        # source IDs are per-instance and the approver must see names.
        fetch_name = label_fetcher(path, lambda d: d.get("source", {}).get("name", ""))
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=f"source {source_id} on collector {collector_id}",
        )
        if ident_error:
            return format_response(status="error", message=ident_error)

        async def _apply_one(name: str) -> dict[str, Any]:
            resp = await request(name, "GET", path)
            if resp.status_code == 404:
                return {
                    "status": "success",
                    "message": (
                        f"Source {source_id} no longer exists on '{name}' — removed "
                        f"between approval and execution; nothing deleted."
                    ),
                }
            ensure_success(resp)
            etag = resp.headers.get("etag", "")
            source_data = resp.json().get("source", {})
            source_name = source_data.get("name", "")
            if source_name != approved_names[name]:
                raise identity_drift_error(
                    name, f"source {source_id}", source_name, approved_names[name], "delete_source",
                )
            headers = {"If-Match": etag} if etag else {}
            del_resp = await request(name, "DELETE", path, headers=headers)
            ensure_success(del_resp)
            logger.info("Source %d (%s) deleted from collector %d on %s",
                        source_id, source_name, collector_id, name)
            return {"status": "success", "source_name": source_name}

        return await multi_instance_write(
            tool_name="delete_source",
            action_summary=f"delete_source(collector={collector_id}, source={source_id})",
            parameters={
                "collector_id": collector_id, "source_id": source_id,
                "source_names": approved_names, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"collector_id": collector_id, "source_id": source_id},
        )

    # --- Approval-gated destructive operations ---

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_collector(
        instance: str,
        collector_id: int,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a collector. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_id: The collector's numeric ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        target_names = _resolve_targets(instance, instances)

        # Capture the collector's identity per target BEFORE the card is
        # sent: collector IDs are per-instance, so the approver must see what
        # the ID actually names everywhere the delete will run — and an
        # unknown ID errors here instead of sending a pointless card.
        approved_names: dict[str, str] = {}
        for target in target_names:
            resp = await request(target, "GET", f"/v1/collectors/{collector_id}")
            if resp.status_code == 404:
                return format_response(
                    status="error",
                    message=(
                        f"Collector {collector_id} not found on instance "
                        f"'{target}' — nothing to delete there. Verify the ID "
                        f"with list_collectors; no approval card was sent."
                    ),
                )
            ensure_success(resp)
            approved_names[target] = str(
                resp.json().get("collector", {}).get("name", "unknown")
            )

        async def _apply_one(name: str) -> dict[str, Any]:
            # Revalidate at execution time — approval is human-paced (TOCTOU,
            # 2026-08-28 review port from qualys-mcp): the approver saw a
            # collector NAME on the card; if the ID now resolves to something
            # else (or nothing), deleting it is not what was approved.
            resp = await request(name, "GET", f"/v1/collectors/{collector_id}")
            if resp.status_code == 404:
                return {
                    "status": "success",
                    "message": (
                        f"Collector {collector_id} no longer exists on "
                        f"'{name}' — removed between approval and execution; "
                        f"nothing deleted."
                    ),
                }
            ensure_success(resp)
            current_name = str(resp.json().get("collector", {}).get("name", "unknown"))
            if current_name != approved_names.get(name):
                raise RuntimeError(
                    f"NOT deleted on '{name}': collector {collector_id} is now "
                    f"named {current_name!r} but the approval card said "
                    f"{approved_names.get(name)!r} — it changed between "
                    f"approval and execution. Re-run delete_collector for a "
                    f"fresh card."
                )
            del_resp = await request(name, "DELETE", f"/v1/collectors/{collector_id}")
            ensure_success(del_resp)
            logger.info("Collector %d (%s) deleted on %s", collector_id, current_name, name)
            return {"status": "success", "collector_name": current_name}

        # Irreversible: collector deletion has no soft-delete in Sumo — agents
        # stop reporting and sources are gone. Always card-gated in enforce mode.
        return await multi_instance_write(
            tool_name="delete_collector",
            action_summary=f"delete_collector({collector_id})",
            parameters={
                "collector_id": collector_id,
                "collector_names": approved_names,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"collector_id": collector_id, "collector_names": approved_names},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_collectors_batch(
        instance: str,
        collector_ids: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete multiple collectors with one approval. Requires Teams approval.

        Args:
            instance: Name of the registered Sumo Logic instance.
            collector_ids: Comma-separated collector IDs to delete.
                           Example: "12345,67890,11111"
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        try:
            ids = [int(x.strip()) for x in collector_ids.split(",") if x.strip()]
        except ValueError:
            return format_response(status="error", message="collector_ids must be comma-separated integers.")

        if not ids:
            return format_response(status="error", message="No collector IDs provided.")

        target_names = _resolve_targets(instance, instances)

        # Identity capture before the card (TOCTOU, 2026-08-28 review port
        # from qualys-mcp): the card must name what each ID resolves to on
        # each target, and execution deletes only what the card covered.
        # Bounded so the pre-flight (and the card itself) stays reviewable.
        if len(ids) * len(target_names) > _BATCH_DELETE_MAX_LOOKUPS:
            return format_response(
                status="error",
                message=(
                    f"{len(ids)} collector id(s) x {len(target_names)} "
                    f"instance(s) exceeds the {_BATCH_DELETE_MAX_LOOKUPS}-"
                    f"lookup cap for one approval card — split the batch so "
                    f"each card stays reviewable."
                ),
            )
        approved_names: dict[str, dict[int, str | None]] = {}
        for target in target_names:
            per_instance: dict[int, str | None] = {}
            for cid in ids:
                resp = await request(target, "GET", f"/v1/collectors/{cid}")
                if resp.status_code == 404:
                    per_instance[cid] = None  # absent at card time
                    continue
                ensure_success(resp)
                per_instance[cid] = str(
                    resp.json().get("collector", {}).get("name", "unknown")
                )
            approved_names[target] = per_instance
        if all(
            name is None
            for per_instance in approved_names.values()
            for name in per_instance.values()
        ):
            return format_response(
                status="error",
                message=(
                    f"None of the {len(ids)} collector id(s) exist on any of "
                    f"the {len(target_names)} target instance(s) — nothing to "
                    f"delete; no approval card was sent."
                ),
            )

        async def _apply_one(name: str) -> dict[str, Any]:
            succeeded: list[dict[str, Any]] = []
            skipped: list[dict[str, Any]] = []
            failed: list[dict[str, Any]] = []
            for cid in ids:
                approved = approved_names.get(name, {}).get(cid)
                try:
                    resp = await request(name, "GET", f"/v1/collectors/{cid}")
                    if resp.status_code == 404:
                        skipped.append({
                            "id": cid,
                            "reason": "no longer exists — nothing deleted",
                        })
                        continue
                    ensure_success(resp)
                    current_name = str(
                        resp.json().get("collector", {}).get("name", "unknown")
                    )
                    if approved is None:
                        failed.append({
                            "id": cid,
                            "error": (
                                f"NOT deleted: collector {cid} did not exist "
                                f"when the card was approved but exists now "
                                f"(named {current_name!r}) — not covered by "
                                f"the approval; re-run for a fresh card."
                            ),
                        })
                        continue
                    if current_name != approved:
                        failed.append({
                            "id": cid,
                            "error": (
                                f"NOT deleted: now named {current_name!r} but "
                                f"the approval card said {approved!r} — re-run "
                                f"for a fresh card."
                            ),
                        })
                        continue
                    del_resp = await request(name, "DELETE", f"/v1/collectors/{cid}")
                    ensure_success(del_resp)
                    succeeded.append({"id": cid, "name": current_name})
                    logger.info("Deleted collector %d (%s) on %s", cid, current_name, name)
                except Exception as e:
                    failed.append({"id": cid, "error": str(e)})
                    logger.error("Failed to delete collector %d on %s: %s", cid, name, e)
            return {
                "status": "success" if not failed else "partial",
                "succeeded": succeeded,
                "skipped": skipped,
                "failed": failed,
            }

        # Irreversible: collector deletion has no soft-delete; always card-gated.
        return await multi_instance_write(
            tool_name="delete_collectors_batch",
            action_summary=f"delete_collectors_batch({len(ids)} collectors: {ids[:5]}{'...' if len(ids) > 5 else ''})",
            parameters={
                "collector_ids": ids,
                "collector_names": approved_names,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"collector_ids": ids, "count": len(ids)},
        )

