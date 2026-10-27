"""Tool-level tests for async_search: search_ids parsing and error envelopes.

Covers the 2026-07-29 bug pair: a JSON-array-encoded search_ids string was
comma-split into bracket-junk ids that all failed lookup individually, and
await_searches then answered status=success / "All searches finished." even
though nothing was awaited.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any
from unittest.mock import patch

import pytest
from mcp.server.fastmcp import FastMCP

from sumologic_mcp.search_jobs import SearchJobManager
from sumologic_mcp.tools import async_search


def _fake_result(**overrides: Any) -> dict[str, Any]:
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


async def _fake_search(**kwargs):
    await asyncio.sleep(0.01)
    return _fake_result()


@pytest.fixture
def mcp() -> FastMCP:
    server = FastMCP("test")
    async_search.register_tools(server)
    return server


@pytest.fixture
async def manager(tmp_path):
    m = SearchJobManager(jobs_dir=tmp_path)
    with patch.object(async_search, "manager", m):
        yield m
    await m.shutdown()


def _tool(mcp: FastMCP, name: str):
    return mcp._tool_manager._tools[name].fn


# --- _lookup_handles parsing ---


async def test_lookup_accepts_json_array_form(manager) -> None:
    handles, errors = async_search._lookup_handles('["sj_x", "sj_y"]')
    assert handles == []
    # Clean ids, no bracket/quote debris from a naive comma split.
    assert set(errors) == {"sj_x", "sj_y"}


async def test_lookup_rejects_malformed_json(manager) -> None:
    with pytest.raises(ValueError, match="does not parse"):
        async_search._lookup_handles('["sj_x"')


# --- await_searches envelopes ---


async def test_await_all_unknown_is_error_not_success(mcp, manager) -> None:
    out = json.loads(await _tool(mcp, "await_searches")(search_ids='["sj_x"]'))
    assert out["status"] == "error"
    assert "All searches finished" not in out.get("message", "")
    assert "sj_x" in out["data"]["errors"]


async def test_await_malformed_json_is_legible_error(mcp, manager) -> None:
    out = json.loads(await _tool(mcp, "await_searches")(search_ids='["sj_x"'))
    assert out["status"] == "error"
    assert "does not parse" in out["message"]


async def test_await_empty_is_required_error(mcp, manager) -> None:
    out = json.loads(await _tool(mcp, "await_searches")(search_ids=""))
    assert out["status"] == "error"
    assert "required" in out["message"]


async def test_await_partial_unknown_flags_errors(mcp, manager) -> None:
    with patch("sumologic_mcp.search_jobs.run_search_job", new=_fake_search):
        h = manager.start(["acme"], query="q", from_time="-1h", to_time="now")
        out = json.loads(
            await _tool(mcp, "await_searches")(search_ids=f"{h.search_id},sj_nope")
        )
    assert out["status"] == "success"
    assert out["data"]["all_done"] is True
    assert "sj_nope" in out["data"]["errors"]
    assert "unknown" in out["message"]


# --- check_searches envelopes ---


async def test_check_all_unknown_is_error(mcp, manager) -> None:
    out = json.loads(await _tool(mcp, "check_searches")(search_ids='["sj_x", "sj_y"]'))
    assert out["status"] == "error"
    assert set(out["data"]["errors"]) == {"sj_x", "sj_y"}


async def test_check_empty_still_lists_all(mcp, manager) -> None:
    out = json.loads(await _tool(mcp, "check_searches")())
    assert out["status"] == "success"
    assert "No background searches" in out["message"]


# --- cancel_search ---


async def test_cancel_rejects_multiple_ids(mcp, manager) -> None:
    out = json.loads(await _tool(mcp, "cancel_search")(search_id="sj_a,sj_b"))
    assert out["status"] == "error"
    assert "exactly one" in out["message"]


async def test_cancel_unwraps_json_single_id(mcp, manager) -> None:
    out = json.loads(await _tool(mcp, "cancel_search")(search_id='["sj_x"]'))
    # Unknown id — but the lookup used the clean id, not '["sj_x"]'.
    assert out["status"] == "error"
    assert "'sj_x'" in out["message"]


# --- response-size guard across a fan-out ---


def _rows_under_budget() -> list[dict[str, Any]]:
    rows = [{"user": f"u{i:03d}", "count": i} for i in range(700)]
    assert json.dumps(rows, indent=2).__len__() < 50_000
    return rows


async def _fake_search_under_budget(**kwargs):
    rows = _rows_under_budget()
    return _fake_result(results=rows, returned_count=len(rows), total_results=len(rows))


async def test_await_spills_fanout_results_that_add_up_over_budget(mcp, manager) -> None:
    """Three sub-jobs each under the inline cap, but 3x over it together:
    the collection call must cache the largest until the response fits."""
    with patch("sumologic_mcp.search_jobs.run_search_job", new=_fake_search_under_budget):
        h = manager.start(["acme", "globex", "initech"], query="q", from_time="-1h", to_time="now")
        raw = await _tool(mcp, "await_searches")(search_ids=h.search_id)
    out = json.loads(raw)
    assert out["data"]["all_done"] is True
    subs = out["data"]["searches"][0]["instances"]
    inline = [n for n, e in subs.items() if "results" in e]
    cached = [n for n, e in subs.items() if "cache_id" in e]
    assert len(inline) <= 1 and len(cached) >= 2
    assert set(inline) | set(cached) == {"acme", "globex", "initech"}
    for n in cached:
        assert "results" not in subs[n]
        assert subs[n]["profile"]["item_count"] == 700
    # Indentation and metadata count toward the same response budget.
    assert len(raw) <= 50_000


async def test_check_without_results_does_not_spill(mcp, manager) -> None:
    with patch("sumologic_mcp.search_jobs.run_search_job", new=_fake_search_under_budget):
        h = manager.start(["acme", "globex", "initech"], query="q", from_time="-1h", to_time="now")
        assert await manager.wait([h], timeout=5)
        out = json.loads(await _tool(mcp, "check_searches")(search_ids=h.search_id))
    subs = out["data"]["searches"][0]["instances"]
    assert all(e.get("results_available") == 700 for e in subs.values())
    assert all(sub.results_inline is not None for sub in h.subjobs.values())


async def test_check_with_results_applies_the_same_guard(mcp, manager) -> None:
    with patch("sumologic_mcp.search_jobs.run_search_job", new=_fake_search_under_budget):
        h = manager.start(["acme", "globex"], query="q", from_time="-1h", to_time="now")
        assert await manager.wait([h], timeout=5)
        raw = await _tool(mcp, "check_searches")(search_ids=h.search_id, include_results=True)
        out = json.loads(raw)
    subs = out["data"]["searches"][0]["instances"]
    assert sum("cache_id" in e for e in subs.values()) >= 1
    assert all("cache_id" in e or "results" in e for e in subs.values())
    assert len(raw) <= 50_000


@pytest.mark.parametrize("tool_name", ["await_searches", "check_searches"])
@pytest.mark.parametrize("wide", [False, True])
async def test_fleet_response_bounds_profiles_and_rows_without_losing_results(mcp, manager, tool_name, wide):
    from sumologic_mcp.cache import cache, CACHE_THRESHOLD_BYTES
    from sumologic_mcp.config import Instance, registry

    names = [f"tenant{i}" for i in range(37)]
    for name in names:
        registry.add(Instance(name, name, "fake-key", "us1", "https://sumo.invalid/api"))
    rows = ([{f"field{i}": "x" * 400 for i in range(50)} for _ in range(10)]
            if wide else _rows_under_budget())

    async def search(**kwargs):
        return _fake_result(results=rows, returned_count=len(rows), total_results=len(rows))

    with patch("sumologic_mcp.search_jobs.run_search_job", new=search):
        handle = manager.start(names, query="q", from_time="-1h", to_time="now")
        assert await manager.wait([handle], timeout=5)
        args = {"search_ids": handle.search_id}
        if tool_name == "check_searches":
            args["include_results"] = True
        raw = await _tool(mcp, tool_name)(**args)
    assert len(raw) <= CACHE_THRESHOLD_BYTES
    out = json.loads(raw)
    assert out["status"] == "success"
    instances = out["data"]["searches"][0]["instances"]
    assert set(instances) == set(names)
    for entry in instances.values():
        assert entry["state"] == "complete"
        if "results" in entry:
            assert entry["results"] == rows
        else:
            assert cache.query(entry["cache_id"], limit=len(rows))["items"] == rows
    if wide:
        assert any(e["profile"].get("details_omitted") for e in instances.values())


async def test_oversized_metadata_is_a_bounded_actionable_error(mcp, manager):
    with patch("sumologic_mcp.search_jobs.run_search_job", new=_fake_search):
        handle = manager.start(["acme"], query="q", from_time="-1h", to_time="now")
        assert await manager.wait([handle], timeout=5)
    handle.subjobs["acme"].error = "x" * 100_000
    raw = await _tool(mcp, "check_searches")(search_ids=handle.search_id)
    out = json.loads(raw)
    assert out["status"] == "error"
    assert "metadata" in out["message"] and "fewer search_ids" in out["message"]
    assert len(raw) <= 50_000
