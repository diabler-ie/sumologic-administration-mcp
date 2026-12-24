"""Check what the registered tools actually report when inventory coverage is uncertain."""

from __future__ import annotations

import json
import logging
from unittest.mock import AsyncMock, patch

import pytest

from sumologic_mcp.cache import cache
from sumologic_mcp.client import PaginatedResult
from sumologic_mcp.server import mcp


async def _call(name, **kwargs) -> dict:
    return json.loads(await mcp._tool_manager._tools[name].fn(instance="acme", **kwargs))


async def test_dashboard_coverage_warnings_survive_projection() -> None:
    page = PaginatedResult([{"id": "d1"}], truncated=True)
    with patch("sumologic_mcp.tools.dashboards.paginate_token", AsyncMock(return_value=page)), \
         patch("sumologic_mcp.tools.dashboards._get_library_dashboards",
               AsyncMock(return_value=([], ["folder unavailable"]))):
        profile = await _call("list_dashboards", max_results=1)

    cid = profile["cache_id"]
    projected = cache.query(cid, fields=["unknown"])
    for response in (profile, cache.profile(cid), projected):
        assert response["truncated"] is True
        assert "max_results" in response["warning"]
        assert "folder unavailable" in response["warning"]
    assert "unknown" in projected["warning"]
    assert projected["has_more"] is False


@pytest.mark.parametrize("tool", ["list_signals", "list_insights"])
async def test_missing_total_does_not_blame_the_time_window(tool) -> None:
    rows = [{"id": "s1", "created": "2026-01-01T01:00:00Z"}]
    with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as request:
        request.return_value = {"data": {"objects": rows}}
        profile = await _call(tool, from_time="2025-01-01T00:00:00Z")
    assert profile["item_count"] == 1
    assert profile["truncated"] is True
    assert "data.total" in profile["warning"]
    assert "hit its limit" not in profile["warning"]
    assert "max_results" not in profile["warning"]
    assert cache.query(profile["cache_id"])["items"] == rows


async def test_incomplete_rule_audit_is_labeled() -> None:
    with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as request:
        request.return_value = {"data": {"objects": [{"id": "r1", "enabled": True}]}}
        result = await _call("audit_cse_rules")
    assert result["data"]["total_rules"] == 1
    assert result["data"]["truncated"] is True
    assert "data.total" in result["data"]["warning"]


async def test_cse_filter_and_coverage_warnings_both_survive() -> None:
    with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as request:
        request.return_value = {"data": {"objects": [{"id": "e1"}]}}
        profile = await _call("list_entities", q='hostname:"host" unknownField:"unused"')
    page = cache.query(profile["cache_id"])
    assert "data.total" in page["warning"]
    assert "Dropped unknown field" in page["warning"]


@pytest.mark.parametrize("tool", ["list_monitors", "get_triggered_monitors"])
async def test_monitor_depth_limit_retains_rows_and_reports_incomplete(tool) -> None:
    monitor = {"id": "m1", "contentType": "Monitor", "status": ["Critical"]}

    async def folder(instance, method, path):
        children = [{"id": "nested", "contentType": "Folder"}]
        if path.endswith("/root"):
            children.append(monitor)
        return {"children": children}

    with patch("sumologic_mcp.tools.monitors.request_json", side_effect=folder) as request:
        result = await _call(tool)
    assert request.await_count == 10
    data = result.get("data", result)
    assert data["truncated"] is True
    assert "depth" in data["warning"]
    assert "max_results" not in data["warning"]
    if tool == "list_monitors":
        assert cache.query(result["cache_id"])["items"] == [monitor]
    else:
        assert data["monitors"] == [monitor]


async def test_empty_monitor_folder_is_complete() -> None:
    with patch("sumologic_mcp.tools.monitors.request_json", new_callable=AsyncMock) as request:
        request.return_value = {"children": []}
        result = await _call("list_monitors")
    assert result["item_count"] == 0
    assert "warning" not in result


async def test_live_tail_filter_stays_out_of_cache_metadata_and_logs(caplog) -> None:
    marker = "SyntheticFilterMarker"
    query = f"_sourceHost={marker}"
    caplog.set_level(logging.INFO)
    with patch("sumologic_mcp.tools.livetail.request_json", new_callable=AsyncMock) as request, \
         patch("sumologic_mcp.tools.livetail.request", new_callable=AsyncMock) as cleanup, \
         patch("sumologic_mcp.tools.livetail.POLL_INTERVAL", 0):
        request.side_effect = [
            {"id": "session1"},
            {"state": {"isStopped": True}, "messages": [{"payload": "example"}]},
        ]
        result = await _call("live_tail", filter_query=query)
    assert request.await_args_list[0].kwargs["json"]["filter"] == query
    cleanup.assert_awaited_once()
    assert result["filter"] == query
    cid = result["cache_id"]
    assert marker not in cid
    assert marker not in json.dumps(cache.profile(cid))
    assert marker not in json.dumps(cache.list_caches())
    assert marker not in caplog.text


async def test_depth_warning_and_result_cap_are_independent() -> None:
    rows = [{"id": "m1"}, {"id": "m2"}]
    partial = PaginatedResult(rows, truncated=True, warning="depth limit")
    with patch("sumologic_mcp.tools.monitors._walk_monitor_tree", AsyncMock(return_value=partial)):
        profile = await _call("list_monitors", max_results=1)
    assert profile["item_count"] == 1
    assert "depth limit" in profile["warning"]
    assert "max_results" in profile["warning"]


async def test_monitor_missing_children_does_not_prove_zero_alerts() -> None:
    with patch("sumologic_mcp.tools.monitors.request_json", AsyncMock(return_value={})):
        result = await _call("get_triggered_monitors")
    assert result["status"] == "error"
    assert "children" in result["message"]


async def test_time_filter_can_match_nothing_on_a_partial_page() -> None:
    rows = [{"id": "s1", "created": "2025-01-01T01:00:00Z"}]
    with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as request:
        request.return_value = {"data": {"objects": rows}}
        profile = await _call("list_signals", from_time="2026-01-01T00:00:00Z")
    assert profile["item_count"] == 0
    page = cache.query(profile["cache_id"])
    assert page["items"] == []
    assert page["truncated"] is True
    assert "data.total" in page["warning"]
