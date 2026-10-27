"""Unit tests for the background search job manager (search_jobs.py)."""

from __future__ import annotations

import asyncio
import json
import os
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import pytest

from sumologic_mcp.search_jobs import (
    _binding,
    HANDLE_RETENTION_SECONDS,
    SearchJobManager,
    TERMINAL_STATES,
    sweep_job_files,
)
from sumologic_mcp.config import registry
from sumologic_mcp.ownership import ProcessOwner


def _fake_result(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "status": "complete",
        "query": "q",
        "time_range": {"from": "2026-01-01T00:00:00", "to": "2026-01-02T00:00:00"},
        "message_count": 2,
        "record_count": 0,
        "total_results": 2,
        "returned_count": 2,
        "truncated": False,
        "results": [{"a": 1}, {"a": 2}],
        "elapsed_seconds": 0.1,
        "scanned_bytes": 123,
    }
    base.update(overrides)
    return base


def _patch_search(fake):
    return patch("sumologic_mcp.search_jobs.run_search_job", new=fake)


# --- Lifecycle ---


async def test_start_returns_immediately_and_completes_inline(tmp_path) -> None:
    async def fake(**kwargs):
        kwargs["progress"]["job_id"] = "J1"
        await asyncio.sleep(0.01)
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert h.overall == "running"

            assert await m.wait([h], timeout=5)
            sub = h.subjobs["acme"]
            assert sub.state == "complete"
            assert sub.results_inline == [{"a": 1}, {"a": 2}]
            assert sub.cache_id is None
            assert sub.result_summary is not None
            assert sub.result_summary["message_count"] == 2
            assert "results" not in sub.result_summary

            status = json.loads((tmp_path / f"{h.search_id}.json").read_text())
            assert status["overall"] == "done"
            assert status["instances"]["acme"]["state"] == "complete"
            assert status["instances"]["acme"]["job_id"] == "J1"
            assert status["counts"] == {"complete": 1}
        finally:
            await m.shutdown()


async def test_large_results_cached_with_long_ttl(tmp_path) -> None:
    big = [{"data": "x" * 100, "n": i} for i in range(1000)]  # ~115KB serialized

    async def fake(**kwargs):
        return _fake_result(results=big, returned_count=len(big), total_results=len(big))

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            sub = h.subjobs["acme"]
            assert sub.state == "complete"
            assert sub.results_inline is None
            assert sub.cache_id is not None
            assert sub.profile is not None
            assert sub.profile["item_count"] == 1000
            # Async results get a longer TTL than the 600s default.
            assert sub.profile["expires_in_seconds"] > 600
        finally:
            await m.shutdown()


async def test_inline_threshold_uses_emitted_serialization(tmp_path) -> None:
    """Rows that are under 50KB compact but over it indented must be cached:
    await_searches emits them indented (2026-09-17: 80KB inline result)."""
    rows = [{f"k{j}": j for j in range(12)} for _ in range(420)]
    assert len(json.dumps(rows)) < 50_000 < len(json.dumps(rows, indent=2))

    async def fake(**kwargs):
        return _fake_result(results=rows, returned_count=len(rows), total_results=len(rows))

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            sub = h.subjobs["acme"]
            assert sub.results_inline is None
            assert sub.cache_id is not None
        finally:
            await m.shutdown()


async def test_spill_inline_results_moves_rows_to_cache(tmp_path) -> None:
    async def fake(**kwargs):
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            sub = h.subjobs["acme"]
            assert sub.results_inline == [{"a": 1}, {"a": 2}]

            m.spill_inline_results(h, sub)
            assert sub.results_inline is None
            assert sub.cache_id is not None
            assert sub.profile is not None and sub.profile["item_count"] == 2
            status = json.loads((tmp_path / f"{h.search_id}.json").read_text())
            assert status["instances"]["acme"]["cache_id"] == sub.cache_id

            m.spill_inline_results(h, sub)  # idempotent
        finally:
            await m.shutdown()


async def test_warning_maps_to_partial(tmp_path) -> None:
    async def fake(**kwargs):
        return _fake_result(status="timeout", warning="Results are PARTIAL ...")

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            sub = h.subjobs["acme"]
            assert sub.state == "partial"
            assert sub.result_summary is not None
            assert "PARTIAL" in sub.result_summary["warning"]
        finally:
            await m.shutdown()


async def test_error_envelope_maps_to_failed(tmp_path) -> None:
    async def fake(**kwargs):
        return {"status": "error", "message": "Search job was cancelled", "query": "q"}

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            sub = h.subjobs["acme"]
            assert sub.state == "failed"
            assert sub.error == "Search job was cancelled"
        finally:
            await m.shutdown()


async def test_exception_maps_to_failed(tmp_path) -> None:
    async def fake(**kwargs):
        raise RuntimeError("HTTP 500 on POST /v1/search/jobs: boom")

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            sub = h.subjobs["acme"]
            assert sub.state == "failed"
            assert "HTTP 500" in (sub.error or "")

            status = json.loads((tmp_path / f"{h.search_id}.json").read_text())
            assert status["overall"] == "done"
            assert status["instances"]["acme"]["error"].startswith("HTTP 500")
        finally:
            await m.shutdown()


async def test_partial_batch_failure_still_finishes(tmp_path) -> None:
    async def fake(*, instance_name, **kwargs):
        if instance_name == "bad":
            raise RuntimeError("boom")
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["good", "bad"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            assert h.overall == "done"
            assert h.subjobs["good"].state == "complete"
            assert h.subjobs["bad"].state == "failed"
        finally:
            await m.shutdown()


# --- Cancellation ---


async def test_cancel_whole_batch(tmp_path) -> None:
    started = asyncio.Event()

    async def fake(**kwargs):
        started.set()
        await asyncio.sleep(30)
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            await asyncio.wait_for(started.wait(), timeout=5)

            assert m.cancel(h.search_id) == ["acme"]
            assert await m.wait([h], timeout=5)
            assert h.subjobs["acme"].state == "cancelled"

            status = json.loads((tmp_path / f"{h.search_id}.json").read_text())
            assert status["overall"] == "done"
        finally:
            await m.shutdown()


async def test_cancel_single_instance(tmp_path) -> None:
    release = asyncio.Event()

    async def fake(**kwargs):
        await release.wait()
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["a", "b"], query="q", from_time="-1h", to_time="now")
            await asyncio.sleep(0.05)

            assert m.cancel(h.search_id, instance="a") == ["a"]
            release.set()
            assert await m.wait([h], timeout=5)
            assert h.subjobs["a"].state == "cancelled"
            assert h.subjobs["b"].state == "complete"
        finally:
            await m.shutdown()


async def test_cancel_before_the_task_ever_ran_still_finishes(tmp_path) -> None:
    """A sub-job cancelled before the loop entered _run_one never executes
    the CancelledError handler, so nothing marked it terminal: the sub-job
    stayed "queued" and the handle "running" until the retention reaper."""
    async def fake(**kwargs):
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert m.cancel(h.search_id) == ["acme"]  # no await in between
            assert h.subjobs["acme"].state == "cancelled"
            assert h.overall == "done"
            assert await m.wait([h], timeout=5)
            assert h.subjobs["acme"].state == "cancelled"

            status = json.loads((tmp_path / f"{h.search_id}.json").read_text())
            assert status["overall"] == "done"
            assert status["instances"]["acme"]["state"] == "cancelled"
        finally:
            await m.shutdown()


async def test_cancel_unknown_instance_raises(tmp_path) -> None:
    async def fake(**kwargs):
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["a"], query="q", from_time="-1h", to_time="now")
            with pytest.raises(ValueError, match="no sub-job"):
                m.cancel(h.search_id, instance="nope")
        finally:
            await m.shutdown()


# --- Concurrency ---


async def test_semaphore_queues_excess_subjobs(tmp_path) -> None:
    release = asyncio.Event()

    async def fake(**kwargs):
        await release.wait()
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path, max_concurrent=1)
        try:
            h = m.start(["a", "b"], query="q", from_time="-1h", to_time="now")
            await asyncio.sleep(0.05)
            states = sorted(s.state for s in h.subjobs.values())
            assert states == ["queued", "running"]
            assert h.overall == "running"

            release.set()
            assert await m.wait([h], timeout=5)
            assert all(s.state == "complete" for s in h.subjobs.values())
        finally:
            await m.shutdown()


async def test_wait_timeout_returns_false(tmp_path) -> None:
    async def fake(**kwargs):
        await asyncio.sleep(30)
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert not await m.wait([h], timeout=0.1)
            assert h.overall == "running"
        finally:
            await m.shutdown()


# --- Handle registry ---


async def test_get_unknown_raises_keyerror(tmp_path) -> None:
    m = SearchJobManager(jobs_dir=tmp_path)
    with pytest.raises(KeyError, match="Unknown search_id"):
        m.get("sj_deadbeef00")


async def test_reap_drops_old_finished_handles(tmp_path) -> None:
    async def fake(**kwargs):
        return _fake_result()

    with _patch_search(fake):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            sid = h.search_id
            assert m.get(sid) is h

            # Age the handle past retention and trigger a reap via get().
            h.finished_at = time.time() - HANDLE_RETENTION_SECONDS - 1
            with pytest.raises(KeyError):
                m.get(sid)
            assert not (tmp_path / f"{sid}.json").exists()
        finally:
            await m.shutdown()


async def test_watch_command_shape(tmp_path) -> None:
    m = SearchJobManager(jobs_dir=tmp_path)
    cmd = m.watch_command("sj_abc")
    assert str(tmp_path / "sj_abc.json") in cmd
    assert '"overall": "running"' in cmd
    assert cmd.strip().endswith(f"cat {tmp_path / 'sj_abc.json'}")


# --- Orphan cleanup ---


async def test_adopted_orphans_deleted_on_first_start(tmp_path) -> None:
    deleted: list[tuple[str, str, str]] = []

    async def fake_request(instance_name, method, path, **kwargs):
        deleted.append((instance_name, method, path))
        return SimpleNamespace(status_code=204)

    async def fake_search(**kwargs):
        return _fake_result()

    with _patch_search(fake_search), patch(
        "sumologic_mcp.search_jobs.request", new=fake_request
    ):
        m = SearchJobManager(jobs_dir=tmp_path)
        try:
            m.adopt_orphans([("acme", "OLDJOB1", _binding(registry.get("acme"))),
                            ("globex", "OLDJOB2", _binding(registry.get("globex")))])
            h = m.start(["acme"], query="q", from_time="-1h", to_time="now")
            assert await m.wait([h], timeout=5)
            await asyncio.gather(*m._cleanup_tasks, return_exceptions=True)
            assert ("acme", "DELETE", "/v1/search/jobs/OLDJOB1") in deleted
            assert ("globex", "DELETE", "/v1/search/jobs/OLDJOB2") in deleted
        finally:
            await m.shutdown()


# --- Startup sweep (sync, no event loop needed) ---


def _write_status(tmp_path, name: str, payload: dict[str, Any]) -> None:
    (tmp_path / f"{name}.json").write_text(json.dumps(payload, indent=2))


def test_sweep_marks_running_files_lost_and_collects_orphans(tmp_path) -> None:
    owner = ProcessOwner(tmp_path / "owners")
    owner.close()  # A dead owner's lock can be claimed by recovery.
    _write_status(tmp_path, "sj_stale", {
        "owner_id": owner.owner_id,
        "search_id": "sj_stale",
        "overall": "running",
        "instances": {
            "a": {"state": "running", "job_id": "J9", "target_binding": "binding-a"},
            "b": {"state": "complete"},
            "c": {"state": "queued"},
        },
        "counts": {"running": 1, "complete": 1, "queued": 1},
    })

    touched, orphans = sweep_job_files(jobs_dir=tmp_path)
    assert touched == 1
    assert orphans == [("a", "J9", "binding-a")]

    payload = json.loads((tmp_path / "sj_stale.json").read_text())
    assert payload["overall"] == "done"
    assert payload["instances"]["a"]["state"] == "lost"
    assert payload["instances"]["b"]["state"] == "complete"
    assert payload["instances"]["c"]["state"] == "lost"  # queued had no job_id
    assert payload["counts"] == {"lost": 2, "complete": 1}
    assert "restarted" in payload["note"]
    # The rewritten file no longer matches the watch_command's grep.
    assert '"overall": "running"' not in (tmp_path / "sj_stale.json").read_text()


def test_sweep_leaves_done_files_alone(tmp_path) -> None:
    payload = {
        "search_id": "sj_done",
        "overall": "done",
        "instances": {"a": {"state": "complete"}},
        "counts": {"complete": 1},
    }
    _write_status(tmp_path, "sj_done", payload)

    touched, orphans = sweep_job_files(jobs_dir=tmp_path)
    assert touched == 0
    assert orphans == []
    assert json.loads((tmp_path / "sj_done.json").read_text()) == payload


def test_sweep_deletes_old_and_malformed_files(tmp_path) -> None:
    _write_status(tmp_path, "sj_old", {"overall": "done", "instances": {}})
    old = tmp_path / "sj_old.json"
    ancient = time.time() - 2 * 86400
    os.utime(old, (ancient, ancient))

    bad = tmp_path / "sj_bad.json"
    bad.write_text("not json{")

    touched, orphans = sweep_job_files(jobs_dir=tmp_path)
    assert touched == 2
    assert orphans == []
    assert not old.exists()
    assert not bad.exists()


def test_sweep_missing_dir_is_noop(tmp_path) -> None:
    touched, orphans = sweep_job_files(jobs_dir=tmp_path / "nope")
    assert touched == 0
    assert orphans == []


def test_terminal_states_cover_all_end_states() -> None:
    assert TERMINAL_STATES == {"complete", "partial", "failed", "cancelled", "lost"}
