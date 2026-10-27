"""MCP resources — static reference material served to clients on demand."""

from __future__ import annotations

import logging
from pathlib import Path

from mcp.server.fastmcp import FastMCP

logger = logging.getLogger(__name__)

_RESOURCES_DIR = Path(__file__).parent

_RESOURCES = [
    {
        "uri": "sumo://reference/query-language",
        "name": "Sumo Logic Query Language",
        "description": "Search query syntax, operators, aggregations, parse commands, and common patterns",
        "file": "query_language.md",
    },
    {
        "uri": "sumo://reference/cloud-siem",
        "name": "Cloud SIEM Reference",
        "description": "CSE pipeline (records/signals/entities/insights), schema v3, entity types, threat hunting patterns",
        "file": "cloud_siem.md",
    },
    {
        "uri": "sumo://reference/api-response-schemas",
        "name": "API Response Schemas",
        "description": "Response shapes for collectors, monitors, dashboards, partitions, and CSE endpoints",
        "file": "api_response_schemas.md",
    },
    {
        "uri": "sumo://reference/cse-rules-syntax",
        "name": "CSE Rules Expression Syntax",
        "description": "Cloud SIEM rule expression language — operators, functions, and patterns for rules, tuning expressions, and suppressions. NOT the same as log search syntax.",
        "file": "cse_rules_syntax.md",
    },
    {
        "uri": "sumo://reference/cse-rules",
        "name": "Cloud SIEM Rules Reference",
        "description": "Complete reference for CSE detection rules — rule types (Match, Chain, Aggregation, Threshold, First Seen, Outlier), configuration, built-in rules, normalized auth/threat rules, tuning expressions, tailoring, insight generation, and rule selection guide",
        "file": "cse_rules_reference.md",
    },
    {
        "uri": "sumo://reference/api-gotchas",
        "name": "API Gotchas",
        "description": "Quirks, pitfalls, and non-obvious behaviors of the Sumo Logic REST APIs",
        "file": "api_gotchas.md",
    },
    {
        "uri": "sumo://reference/limitations",
        "name": "Known Limitations",
        "description": "What the MCP server and underlying APIs cannot do, with workarounds",
        "file": "limitations.md",
    },
    {
        "uri": "sumo://reference/script-actions",
        "name": "Script Actions Reference",
        "description": "Setup, configuration, and troubleshooting for Script Action sources on Installed Collectors — automated response via scheduled searches",
        "file": "script_actions.md",
    },
]


def register_resources(mcp: FastMCP) -> None:
    """Register all static reference resources with the MCP server."""
    for res in _RESOURCES:
        file_path = _RESOURCES_DIR / res["file"]
        content = file_path.read_text(encoding="utf-8")

        # Use a closure to capture content for each resource
        def _make_handler(text: str):
            async def handler() -> str:
                return text
            return handler

        mcp.resource(
            uri=res["uri"],
            name=res["name"],
            description=res["description"],
        )(_make_handler(content))

    logger.info("Registered %d MCP resources", len(_RESOURCES))
