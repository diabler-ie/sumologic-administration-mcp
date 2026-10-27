"""Integration tests for list_signals and list_insights tools.

Mocks paginate_cse to verify the tools correctly wire query parsing,
API calls, client-side filtering, time filtering, and caching.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, patch

import pytest

from sumologic_mcp.client import PaginatedResult


def _make_signals(count: int, **overrides) -> list[dict]:
    signals = []
    for i in range(count):
        s = {
            "id": f"sig-{i}",
            "name": f"Signal {i}",
            "ruleId": "MATCH-S00001",
            "severity": 5,
            "status": {"name": "new", "displayName": "New"},
            "created": f"2026-05-0{min(i+1, 7)}T10:00:00",
            "entity": {"value": f"host-{i}", "type": "hostname"},
        }
        s.update(overrides)
        signals.append(s)
    return signals


def _make_insights(count: int, **overrides) -> list[dict]:
    insights = []
    for i in range(count):
        ins = {
            "id": f"ins-{i}",
            "readableId": f"INSIGHT-202605{i:04d}",
            "name": f"Insight {i}",
            "severity": "HIGH",
            "status": {"name": "new", "displayName": "New"},
            "created": f"2026-05-0{min(i+1, 7)}T10:00:00",
            "entity": {"value": f"host-{i}", "type": "hostname"},
            "resolution": None,
        }
        ins.update(overrides)
        insights.append(ins)
    return insights


@pytest.fixture
def mock_paginate():
    with patch("sumologic_mcp.tools.cse_insights.paginate_cse", new_callable=AsyncMock) as m:
        yield m


@pytest.fixture
def fresh_cache(monkeypatch):
    from sumologic_mcp.cache import ResponseCache
    new_cache = ResponseCache()
    monkeypatch.setattr("sumologic_mcp.cache.cache", new_cache)
    return new_cache


@pytest.fixture
def mock_instance(monkeypatch):
    """Register a fake instance so @multi_instance doesn't reject the call."""
    from sumologic_mcp.config import Instance, registry
    inst = Instance("test-inst", "fake-id", "fake-key", "us1", "https://api.sumologic.com/api")
    registry.add(inst)
    yield
    registry._instances.pop("test-inst", None)


def _get_tool_fn(name: str):
    """Get the raw async function for a registered MCP tool."""
    from sumologic_mcp.server import mcp
    tool = mcp._tool_manager._tools[name]
    return tool.fn


class TestListSignals:
    async def test_basic_call_returns_cached_profile(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        signals = _make_signals(3)
        mock_paginate.return_value = PaginatedResult(items=signals, truncated=False)

        fn = _get_tool_fn("list_signals")
        result = await fn(instance="test-inst")

        parsed = json.loads(result)
        assert parsed["item_count"] == 3
        assert "cache_id" in parsed

    async def test_q_param_forwarded_to_api(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.return_value = PaginatedResult(items=[], truncated=False)

        fn = _get_tool_fn("list_signals")
        await fn(instance="test-inst", q="status:new")

        call_path = mock_paginate.call_args[0][1]
        # Plain string values are quoted by _parse_q_clauses before URL-encoding.
        assert 'status%3A%22new%22' in call_path or 'status:"new"' in call_path

    async def test_ruleId_sent_to_api_not_client_filtered(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.return_value = PaginatedResult(items=[], truncated=False)

        fn = _get_tool_fn("list_signals")
        await fn(instance="test-inst", q="ruleId:MATCH-S00147")

        call_path = mock_paginate.call_args[0][1]
        assert "ruleId" in call_path

    async def test_negated_clause_forwarded_not_client_filtered(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        """`-status:closed` used to become a client filter on a field named
        `-status`, which no item has — every call returned zero signals."""
        signals = _make_signals(3)
        mock_paginate.return_value = PaginatedResult(items=signals, truncated=False)

        fn = _get_tool_fn("list_signals")
        result = await fn(instance="test-inst", q="-status:closed")

        call_path = mock_paginate.call_args[0][1]
        assert "-status%3A%22closed%22" in call_path
        parsed = json.loads(result)
        assert parsed["item_count"] == 3

    async def test_negated_unknown_field_is_an_error_not_zero(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.return_value = PaginatedResult(items=_make_signals(3), truncated=False)

        fn = _get_tool_fn("list_signals")
        result = await fn(instance="test-inst", q='-assignedTo:"bob"')

        parsed = json.loads(result)
        assert parsed["status"] == "error"
        assert "-assignedTo" in parsed["message"]
        mock_paginate.assert_not_called()

    async def test_time_filter_applied(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        signals = _make_signals(5)
        mock_paginate.return_value = PaginatedResult(items=signals, truncated=False)

        fn = _get_tool_fn("list_signals")
        result = await fn(
            instance="test-inst",
            from_time="2026-05-04T00:00:00",
            to_time="2026-05-06T00:00:00",
        )

        parsed = json.loads(result)
        assert parsed["item_count"] < 5
        assert parsed["time_filter"]["from"] == "2026-05-04T00:00:00"

    async def test_overfetches_when_filtering(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.return_value = PaginatedResult(items=[], truncated=False)

        fn = _get_tool_fn("list_signals")
        await fn(instance="test-inst", from_time="-7d", max_results=50)

        call_kwargs = mock_paginate.call_args
        max_items = call_kwargs[1].get("max_items") or call_kwargs[0][2] if len(call_kwargs[0]) > 2 else None
        if max_items is None:
            max_items = call_kwargs[1].get("max_items")
        assert max_items >= 250, "Should overfetch (max_results * 5) when time filtering"

    async def test_error_returns_error_response(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.side_effect = RuntimeError("HTTP 400: limit too large")

        fn = _get_tool_fn("list_signals")
        result = await fn(instance="test-inst")

        parsed = json.loads(result)
        assert parsed["status"] == "error"
        assert "400" in parsed["message"]


class TestListInsights:
    async def test_basic_call(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        insights = _make_insights(2)
        mock_paginate.return_value = PaginatedResult(items=insights, truncated=False)

        fn = _get_tool_fn("list_insights")
        result = await fn(instance="test-inst")

        parsed = json.loads(result)
        assert parsed["item_count"] == 2

    async def test_uses_insights_endpoint(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.return_value = PaginatedResult(items=[], truncated=False)

        fn = _get_tool_fn("list_insights")
        await fn(instance="test-inst")

        call_path = mock_paginate.call_args[0][1]
        assert "/sec/v1/insights" in call_path
        assert "/signals" not in call_path

    async def test_time_filter_metadata_in_response(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        insights = _make_insights(3)
        mock_paginate.return_value = PaginatedResult(items=insights, truncated=False)

        fn = _get_tool_fn("list_insights")
        result = await fn(instance="test-inst", from_time="-24h")

        parsed = json.loads(result)
        assert "time_filter" in parsed
        assert parsed["time_filter"]["from"] == "-24h"


class TestGetInsightComments:
    @pytest.fixture
    def mock_request_json(self):
        with patch(
            "sumologic_mcp.tools.cse_insights.request_json",
            new_callable=AsyncMock,
        ) as m:
            yield m

    async def test_returns_comments_list(
        self, mock_request_json: AsyncMock, mock_instance,
    ) -> None:
        mock_request_json.return_value = {
            "data": {
                "comments": [
                    {
                        "id": "1495",
                        "author": {"username": "analyst@example.com"},
                        "timestamp": "2026-05-11T16:41:36.857528",
                        "body": "FP — bulk send mailbox tripping send-limit alert",
                    }
                ]
            },
            "errors": [],
        }

        fn = _get_tool_fn("get_insight_comments")
        result = await fn(instance="test-inst", insight_id="abc-123")

        parsed = json.loads(result)
        assert parsed["status"] == "success"
        comments = parsed["data"]
        assert isinstance(comments, list)
        assert comments[0]["author"]["username"] == "analyst@example.com"
        assert "FP" in comments[0]["body"]

    async def test_uses_comments_endpoint(
        self, mock_request_json: AsyncMock, mock_instance,
    ) -> None:
        mock_request_json.return_value = {"data": {"comments": []}, "errors": []}

        fn = _get_tool_fn("get_insight_comments")
        await fn(instance="test-inst", insight_id="abc-123")

        call_path = mock_request_json.call_args[0][2]
        assert call_path == "/sec/v1/insights/abc-123/comments"

    async def test_error_returns_error_response(
        self, mock_request_json: AsyncMock, mock_instance,
    ) -> None:
        mock_request_json.side_effect = RuntimeError("HTTP 404: insight not found")

        fn = _get_tool_fn("get_insight_comments")
        result = await fn(instance="test-inst", insight_id="nope")

        parsed = json.loads(result)
        assert parsed["status"] == "error"
        assert "404" in parsed["message"]


class TestListSignalsEndpoint:
    """Verify list_signals uses the correct endpoint (regression for /signals/all bug)."""

    async def test_signals_endpoint_not_signals_all(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.return_value = PaginatedResult(items=[], truncated=False)

        fn = _get_tool_fn("list_signals")
        await fn(instance="test-inst")

        call_path = mock_paginate.call_args[0][1]
        assert "/sec/v1/signals" in call_path
        assert "/signals/all" not in call_path

    async def test_no_sort_params_sent(
        self, mock_paginate: AsyncMock, fresh_cache, mock_instance,
    ) -> None:
        mock_paginate.return_value = PaginatedResult(items=[], truncated=False)

        fn = _get_tool_fn("list_signals")
        await fn(instance="test-inst")

        call_path = mock_paginate.call_args[0][1]
        assert "sortBy" not in call_path
        assert "sortDir" not in call_path
