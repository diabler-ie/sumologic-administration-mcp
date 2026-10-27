"""Tool-level tests for tools/search.py: envelopes the search tools build on
top of run_search_job results."""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, patch

import pytest
from mcp.server.fastmcp import FastMCP

from sumologic_mcp.tools import search as search_tools


def _job_result(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "status": "complete",
        "query": "q",
        "time_range": {"from": "2026-01-01T00:00:00", "to": "2026-01-02T00:00:00"},
        "message_count": 1,
        "record_count": 0,
        "total_results": 1,
        "returned_count": 1,
        "truncated": False,
        "results": [{"a": 1}],
        "elapsed_seconds": 0.1,
        "scanned_bytes": 123,
    }
    base.update(overrides)
    return base


@pytest.fixture
def mcp() -> FastMCP:
    server = FastMCP("test")
    search_tools.register_tools(server)
    return server


def _tool(mcp: FastMCP, name: str):
    return mcp._tool_manager._tools[name].fn


def _patch_job(result: dict[str, Any]):
    return patch.object(search_tools, "run_search_job", new=AsyncMock(return_value=result))


@pytest.fixture
def fresh_cache(monkeypatch):
    from sumologic_mcp.cache import ResponseCache
    new_cache = ResponseCache()
    monkeypatch.setattr("sumologic_mcp.cache.cache", new_cache)
    return new_cache


def _big_rows(n: int = 600) -> list[dict[str, Any]]:
    return [{"user_username": f"user{i:04d}@example.test", "metadata_product": "p", "_count": i} for i in range(n)]


class TestResponseSizeGuard:
    """Every tool that returns run_search_job rows applies the same >50KB
    cache-and-profile policy; the 2026-09-17 bug log caught run_aggregation
    returning 88KB inline while run_search cached at the same size."""

    async def test_run_aggregation_caches_large_results(self, mcp, fresh_cache) -> None:
        rows = _big_rows()
        with _patch_job(_job_result(results=rows, returned_count=len(rows), total_results=len(rows), record_count=len(rows))):
            out = json.loads(await _tool(mcp, "run_aggregation")(
                instance="acme", query="* | count by user_username, metadata_product",
            ))
        assert out["cached"] is True
        assert out["cache_id"].startswith("aggregation_acme")
        assert out["record_count"] == len(rows)
        assert "results" not in out
        assert out["cache_id"] in fresh_cache._store

    async def test_run_search_still_caches_large_results(self, mcp, fresh_cache) -> None:
        rows = _big_rows()
        with _patch_job(_job_result(results=rows, returned_count=len(rows), total_results=len(rows))):
            out = json.loads(await _tool(mcp, "run_search")(instance="acme", query="*"))
        assert out["cached"] is True
        assert out["cache_id"].startswith("search_acme")

    async def test_count_by_source_category_caches_large_results(self, mcp, fresh_cache) -> None:
        rows = _big_rows()
        with _patch_job(_job_result(results=rows, returned_count=len(rows), total_results=len(rows))):
            out = json.loads(await _tool(mcp, "count_by_source_category")(instance="acme"))
        assert out["cached"] is True

    async def test_small_results_stay_inline(self, mcp, fresh_cache) -> None:
        rows = _big_rows(5)
        with _patch_job(_job_result(results=rows, returned_count=5, total_results=5)):
            out = json.loads(await _tool(mcp, "run_aggregation")(
                instance="acme", query="* | count by user_username",
            ))
        assert out["results"] == rows
        assert "cached" not in out

    async def test_warning_survives_caching(self, mcp, fresh_cache) -> None:
        rows = _big_rows()
        with _patch_job(_job_result(results=rows, returned_count=len(rows), total_results=len(rows), status="timeout", warning="Results are PARTIAL")):
            out = json.loads(await _tool(mcp, "run_aggregation")(
                instance="acme", query="* | count by user_username",
            ))
        assert out["cached"] is True
        assert out["warning"].startswith("Results are PARTIAL")


class TestSampleFields:
    async def test_job_error_is_propagated_not_reported_as_no_data(self, mcp) -> None:
        """run_search_job returns an error envelope (no "results") when the
        backend rejected the query. sample_fields used to read an empty
        result list from it and answer "No messages found ... widen
        from_time", hiding the real failure."""
        err = {
            "status": "error",
            "message": "The search job completed without scanning any data because the backend rejected the query: No definition found for function toDate(Long)",
            "query": '_sourceCategory="/x" *',
        }
        with _patch_job(err):
            out = json.loads(await _tool(mcp, "sample_fields")(
                instance="acme", source_category="/x",
            ))
        assert out["status"] == "error"
        assert "rejected the query" in out["message"]
        assert "No messages found" not in out["message"]
        assert out["data"]["query"] == '_sourceCategory="/x" *'

    async def test_empty_result_still_reports_no_data(self, mcp) -> None:
        with _patch_job(_job_result(results=[], returned_count=0, total_results=0, message_count=0)):
            out = json.loads(await _tool(mcp, "sample_fields")(
                instance="acme", source_category="/x",
            ))
        assert out["status"] == "success"
        assert "No messages found" in out["message"]
        assert out["data"] == {"fields": [], "sample_count": 0}

    async def test_fields_are_grouped(self, mcp) -> None:
        msgs = [
            {"_raw": "a=1", "_sourceCategory": "/x", "user": "alice"},
            {"_raw": "a=2", "_sourceCategory": "/x", "user": "bob"},
        ]
        with _patch_job(_job_result(results=msgs, returned_count=2, total_results=2, message_count=2)):
            out = json.loads(await _tool(mcp, "sample_fields")(
                instance="acme", source_category="/x",
            ))
        assert out["status"] == "success"
        assert out["data"]["sample_count"] == 2
        names = {f["field"] for f in out["data"]["fields"]}
        assert {"_raw", "_sourceCategory", "user"} <= names
