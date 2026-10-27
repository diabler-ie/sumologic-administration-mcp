"""list_collectors collector_type filter (docs/decisions.md).

The upstream /v1/collectors `filter` param silently ignores unknown values
and returns the full set (verified live 2026-07-15), so invalid input must
be rejected client-side before any request is made.
"""

from __future__ import annotations

import json

from sumologic_mcp.tools.collectors import _COLLECTOR_TYPE_FILTERS


def test_canonical_filter_values() -> None:
    assert _COLLECTOR_TYPE_FILTERS == {
        "hosted": "Hosted",
        "installed": "Installed",
        "hosted+installed": "Hosted+Installed",
    }


async def test_invalid_collector_type_rejected_before_network() -> None:
    from sumologic_mcp.server import mcp

    # Instance name is irrelevant: validation must reject before any
    # request, so no registered instance (and no network) is needed.
    result = await mcp.call_tool(
        "list_collectors",
        {"instance": "nonexistent", "collector_type": "bogus"},
    )
    data = json.loads(result[1]["result"])
    assert data["status"] == "error"
    assert "collector_type" in data["message"]
    assert "Hosted+Installed" in data["message"]
