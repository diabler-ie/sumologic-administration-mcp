"""Sumo Logic MCP Server.

Provides tools for investigating, monitoring, and managing Sumo Logic
deployments. Supports multiple instances with different credentials.
"""

from __future__ import annotations

import importlib
import logging
import logging.handlers
import os
import pkgutil
import sys
from contextlib import asynccontextmanager

import anyio
from mcp.server.fastmcp import FastMCP

from . import tools as tools_pkg
from . import approval as approval_mod
from .approval import sweep_stale_signals, start_approvals, shutdown_approvals
from .client import close_clients
from .config import registry, CONFIG_DIR
from .resources import register_resources
from .cache import sweep_mirrors
from .search_jobs import manager as search_manager, sweep_job_files
from .util import enforce_strict_tool_args

# Reject unknown tool arguments instead of silently dropping them — a
# misnamed arg (time_range= on a tool that takes from_time=) otherwise runs
# the query with defaults and no indication anything was ignored. Must run
# before the tool modules register below.
enforce_strict_tool_args()

logger = logging.getLogger(__name__)


def _gz_rotator(source: str, dest: str) -> None:
    import gzip
    with open(source, "rb") as f_in, gzip.open(dest, "wb") as f_out:
        f_out.writelines(f_in)
    os.remove(source)


def configure_logging() -> logging.Handler:
    """Attach runtime handlers only when the server actually starts."""
    level = os.environ.get("SUMO_LOG_LEVEL", "INFO").upper()
    log_format = "%(asctime)s %(levelname)s %(name)s: %(message)s"
    date_format = "%Y-%m-%d %H:%M:%S"
    logging.basicConfig(level=getattr(logging, level, logging.INFO), format=log_format, datefmt=date_format, stream=sys.stderr)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    handler = logging.handlers.TimedRotatingFileHandler(CONFIG_DIR / "server.log", when="midnight", backupCount=0)
    handler.setFormatter(logging.Formatter(log_format, datefmt=date_format))
    handler.setLevel(logging.INFO)
    handler.namer = lambda name: name + ".gz"
    handler.rotator = _gz_rotator
    logging.getLogger().addHandler(handler)
    return handler


@asynccontextmanager
async def server_lifespan(server: FastMCP):
    handler = configure_logging()
    start_approvals()
    if approval_mod.mode.auto:
        logger.warning(
            "APPROVAL MODE: auto (%s) — every WRITE tool auto-approves and executes "
            "on its first call; no confirm_token, no Teams card. Testing mode.",
            approval_mod.mode.source,
        )
    else:
        logger.info("Approval mode: enforce")
    try:
        logger.info("Loaded %d instance(s) from config file", registry.load_from_file())
        sweep_stale_signals()
        sweep_mirrors()
        _, orphans = sweep_job_files()
        search_manager.adopt_orphans(orphans)
        yield {}
    finally:
        try:
            # Transport cancellation must not skip owned-task/client cleanup.
            with anyio.CancelScope(shield=True):
                try:
                    await shutdown_approvals()
                finally:
                    try:
                        await search_manager.shutdown()
                    finally:
                        await close_clients()
        finally:
            logging.getLogger().removeHandler(handler)
            handler.close()


def validate_write_policies(server: FastMCP) -> None:
    for tool in server._tool_manager._tools.values():
        fn = tool.fn
        if "[WRITE]" not in (fn.__doc__ or ""):
            continue
        if (not getattr(fn, "_is_write", False)
                or not getattr(fn, "_captures_write_context", False)
                or getattr(fn, "_write_policy", None) not in {"confirmation", "approval"}):
            raise RuntimeError(f"{tool.name}: WRITE tool has no enforced execution policy")


def create_server() -> FastMCP:
    # Read once, here, so a bad value refuses to start the server and the
    # instructions below can tell the model which mode it is talking to.
    mode = approval_mod.configure_mode_from_env()
    instructions = (
            "Sumo Logic MCP server for investigating security incidents, auditing "
            "SIEM health, and managing deployments across multiple Sumo Logic instances.\n\n"
            "IMPORTANT WORKFLOW RULES:\n"
            "1. Always register an instance with register_instance before using any other tools.\n"
            "2. Start investigations with aggregation queries (count_by_source_category, "
            "count_by_field) before fetching raw logs with run_search. This gives you "
            "true totals and prevents incomplete-data mistakes.\n"
            "3. Tools marked [READ] are safe to run without confirmation. Tools "
            "marked [WRITE] modify the environment and come in two safeguard "
            "tiers. Soft tier ('Requires confirmation'): the server enforces a "
            "two-step acknowledgement — the first call performs NO write; it "
            "returns status=confirmation_required with a single-use confirm_token "
            "bound to those exact arguments. Show the user what will happen, get "
            "their explicit OK in chat, then repeat the call with confirm_token "
            "(10-minute expiry). This prevents accidental one-call execution but "
            "does not authenticate a human. Hard tier ('Requires Teams "
            "approval'): the call submits one Teams approval card (covering the "
            "whole multi-instance batch) and returns a watch_command.\n"
            "4. List tools return a schema profile and cache_id, not raw items. "
            "Use query_cached(cache_id, fields, filter) to selectively retrieve only the fields you need. "
            "This keeps context usage minimal. Use list_caches to see active cache entries. "
            "Each cached result is also mirrored to an on-disk JSON file (the `file` path in the "
            "profile/response) — run jq/python against that file for aggregation, distinct values, "
            "sorts, or joins the query_cached grammar can't express; the file outlives the 10-min "
            "cache TTL (mirrors are retained ~24h / 1GB total, then swept). "
            "Don't read the raw file into context.\n"
            "5. To check SIEM record health, query `_index=sec_record_failure | count by _sourceCategory`. "
            "This is the fastest way to find broken log mappings. Compare failure counts against raw log "
            "volume for the same _sourceCategory to determine if a source is totally or partially failing. "
            "See sumo://reference/cloud-siem for the full investigation workflow.\n"
            "6. Rule IDs (e.g. LEGACY-U00001, MATCH-S00402) are auto-assigned per instance and are NOT "
            "portable across instances. The same rule logic may have different IDs on different customer "
            "instances if rules were created in a different order. When performing multi-instance operations "
            "that reference rule IDs (creating tuning expressions, custom insights, toggling rules), always "
            "verify the rule ID maps to the expected rule on each target instance — look up by name, not ID. "
            "Note: SUMOSEARCH-* rule IDs (signals from scheduled searches with CseSignalNotification) are "
            "NOT CSE-managed rules — list_rules excludes them and create_rule_tuning_expression returns 400 "
            "if you try to bind to them. Suppress that noise by editing the underlying scheduled search query "
            "instead. See sumo://reference/cloud-siem § \"Scheduled Search Signal Generation\".\n"
            "7. Approval-gated tools return a `watch_command` in their response. ALWAYS run this command "
            "using the Bash tool with `run_in_background=true` immediately after receiving it. This lets "
            "you be notified automatically when the approval is granted or declined, without polling. "
            "Do NOT call check_approval_status in a loop — use the watch_command instead.\n"
            "8. Log mapping IDs (like rule IDs) are NOT portable across instances for custom mappings "
            "(source: \"user\"). Each instance generates unique UUIDs. Built-in mappings (source: \"jask\") "
            "DO have consistent IDs across all instances. When performing multi-instance log mapping "
            "operations, look up custom mappings by name or eventIdPattern on each instance, not by ID. "
            "See sumo://reference/api-gotchas § \"Log mapping IDs are NOT portable\" for details.\n"
            "9. All tools return JSON with a {status, message, data} envelope. WRITE tools include the "
            "created/updated object in data.\n"
            "10. List tools return {cache_id, source, item_count, schema, sample} instead of raw items. "
            "Use query_cached(cache_id, fields, filter) to selectively retrieve specific fields. The "
            "schema object shows field names, types, and presence rates.\n"
            "11. Most tools accept an `instances` parameter (comma-separated names or \"all\") for parallel "
            "fan-out across registered instances. When set, results are returned in a "
            "{multi_instance, total_instances, succeeded, failed, results, errors} envelope keyed by "
            "instance name. The single `instance` parameter is ignored when `instances` is set.\n"
            "12. For suppressionWindowSize semantics, script action setup, and custom insight AND/OR logic, "
            "see sumo://reference/cse-rules, sumo://reference/script-actions, and the create_custom_insight "
            "tool docstring respectively.\n"
            "13. For slow searches (wide time ranges, fleet-wide fan-outs), use start_search instead of "
            "run_search — it returns a search_id immediately while the search runs in the background. "
            "Run the returned watch_command with the Bash tool and run_in_background=true to be notified "
            "when all instances finish, or collect with await_searches. Do NOT call check_searches in a "
            "polling loop. run_search remains the right choice for quick interactive queries."
    )
    if mode.auto:
        instructions += (
            f"\n14. APPROVAL MODE IS AUTO ({mode.source}): this is a TESTING server. Every "
            "[WRITE] tool executes on its first call — there is no confirm_token round-trip "
            "and no Teams card; the server auto-approves and returns the result inline, "
            "stamped approval_mode=\"auto\". Never tell the user a confirmation or approval "
            "is pending. Still state what each write will do before calling it."
        )
    mcp = FastMCP(name="sumologic", lifespan=server_lifespan, instructions=instructions)

    # Register all tool modules by discovering any submodule of `tools` that
    # exposes a `register_tools(mcp)` function. Drop a new module into
    # `src/sumologic_mcp/tools/` and it wires itself up on next start.
    _registered: list[str] = []
    for mod_info in pkgutil.iter_modules(tools_pkg.__path__):
        module = importlib.import_module(f"{tools_pkg.__name__}.{mod_info.name}")
        register = getattr(module, "register_tools", None)
        if callable(register):
            register(mcp)
            _registered.append(mod_info.name)
    logger.info("Registered tools from %d modules: %s", len(_registered), ", ".join(sorted(_registered)))

    # Register reference resources
    register_resources(mcp)

    validate_write_policies(mcp)
    return mcp


mcp = create_server()


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
