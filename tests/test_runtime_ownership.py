"""Process, lifecycle, and registry contracts; no Sumo credentials/network."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import httpx
import pytest
import anyio

from sumologic_mcp import approval, client, search_jobs, server
from sumologic_mcp.config import registry, state_paths
from sumologic_mcp.search_jobs import SearchJobManager, _binding, sweep_job_files


async def call(tool_name, **arguments):
    result = await server.mcp.call_tool(tool_name, arguments)
    return json.loads(result[0][0].text)


def status_file(directory, owner_id):
    path = directory / "sj_test.json"
    path.write_text(json.dumps({
        "overall": "running", "owner_id": owner_id,
        "instances": {"acme": {"state": "running", "job_id": "J1", "target_binding": _binding(registry.get("acme"))}},
    }))
    os.utime(path, (1, 1))  # age is never evidence of a dead owner
    return path


def test_second_process_cannot_sweep_live_search_but_recovers_dead_owner(tmp_path):
    script = """
from pathlib import Path
import sys
from sumologic_mcp.ownership import ProcessOwner
owner = ProcessOwner(Path(sys.argv[1]) / 'owners')
print(owner.owner_id, flush=True)
sys.stdin.read()
"""
    process = subprocess.Popen([sys.executable, "-c", script, str(tmp_path)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        owner_id = process.stdout.readline().strip()
        assert len(owner_id) == 32
        path = status_file(tmp_path, owner_id)
        original = path.read_bytes()
        assert sweep_job_files(tmp_path, max_age_seconds=0) == (0, [])
        assert path.read_bytes() == original
        process.terminate()
        process.wait(timeout=5)
        count, orphans = sweep_job_files(tmp_path)
        assert count == 1 and orphans == [("acme", "J1", _binding(registry.get("acme")))]
        assert json.loads(path.read_text())["instances"]["acme"]["state"] == "lost"
        assert sweep_job_files(tmp_path) == (0, [])  # only one recovery claim
        assert path.stat().st_mode & 0o777 == 0o600
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stdin.close()
        process.stdout.close()


@pytest.mark.parametrize("owner", [None, "", "a" * 32, "../../untrusted"])
def test_unknown_or_legacy_owner_never_authorizes_cleanup(tmp_path, owner):
    path = status_file(tmp_path, owner)
    original = path.read_bytes()
    assert sweep_job_files(tmp_path, max_age_seconds=0) == (0, [])
    assert path.read_bytes() == original


def test_sweep_rereads_under_lock_to_avoid_duplicate_cleanup(tmp_path, monkeypatch):
    path = status_file(tmp_path, "a" * 32)

    @contextmanager
    def another_sweeper_finished(*args):
        payload = json.loads(path.read_text())
        payload["overall"] = "done"
        path.write_text(json.dumps(payload))
        yield True

    monkeypatch.setattr(search_jobs, "claim_abandoned", another_sweeper_finished)
    assert sweep_job_files(tmp_path) == (0, [])


async def test_orphan_cleanup_requires_matching_credentials(http):
    original = _binding(registry.get("acme"))
    registry.add(replace(registry.get("acme"), access_key="rotated"))
    await SearchJobManager._delete_orphan("acme", "J1", original)
    assert not http[1]
    await SearchJobManager._delete_orphan("acme", "J2", _binding(registry.get("acme")))
    assert len(http[1]) == 1 and http[1][0].method == "DELETE"
    assert http[1][0].url.path.endswith("/J2")


async def test_queued_searches_share_one_window_and_keep_timezone(http, tmp_path, monkeypatch):
    clock = [datetime(2026, 9, 17, 16, tzinfo=timezone.utc)]

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock[0].astimezone(tz)

    monkeypatch.setattr(search_jobs, "datetime", Clock)

    def respond(req):
        if req.method == "POST":
            clock[0] += timedelta(hours=2)  # next queued job starts much later
            return httpx.Response(202, json={"id": "J1"})
        return httpx.Response(200, json={"state": "DONE GATHERING RESULTS", "messageCount": 0, "recordCount": 0})

    http[0]["handler"] = respond
    manager = SearchJobManager(tmp_path, max_concurrent=1)
    try:
        handle = manager.start(["acme", "globex"], "q", "-1h", "now", timezone="America/New_York")
        assert await manager.wait([handle], timeout=5)
        assert all(s.state == "complete" for s in handle.subjobs.values())
        bodies = [json.loads(r.content) for r in http[1] if r.method == "POST"]
        assert len(bodies) == 2 and bodies[0] == bodies[1]
        assert bodies[0]["from"] == "2026-09-17T11:00:00"
        assert bodies[0]["to"] == "2026-09-17T12:00:00"
        assert bodies[0]["timeZone"] == "America/New_York"
    finally:
        await manager.shutdown()


async def test_search_refuses_registration_change_while_queued(http, tmp_path):
    manager = SearchJobManager(tmp_path)
    try:
        handle = manager.start(["acme"], "q", "-1h", "now")
        registry.add(replace(registry.get("acme"), access_key="rotated"))
        assert await manager.wait([handle], timeout=5)
        assert handle.subjobs["acme"].state == "failed"
        assert not http[1]
    finally:
        await manager.shutdown()


@pytest.mark.parametrize("accepted", [True, False])
async def test_registration_candidate_is_not_published_during_validation(monkeypatch, accepted):
    from sumologic_mcp.tools import instance
    snapshot = registry.snapshot("acme")
    started, finish = asyncio.Event(), asyncio.Event()
    persisted = []

    async def validate(candidate):
        assert candidate.access_key == "rotated"
        started.set()
        await finish.wait()
        return accepted

    monkeypatch.setattr(instance, "validate_credentials", validate)
    monkeypatch.setattr(registry, "save_to_file", lambda: persisted.append(registry.get("acme")))
    task = asyncio.create_task(call("register_instance", name="acme", access_id="new-id", access_key="rotated", deployment="us1"))
    await asyncio.wait_for(started.wait(), 3)
    assert registry.validate_snapshot(snapshot) is snapshot.instance
    finish.set()
    result = await task
    if accepted:
        assert result["status"] == "success" and len(persisted) == 1
        with pytest.raises(ValueError, match="registration changed"):
            registry.validate_snapshot(snapshot)
    else:
        assert result["status"] == "error" and not persisted
        assert registry.validate_snapshot(snapshot) is snapshot.instance


def test_registry_commit_rolls_back_and_rejects_stale_candidates(monkeypatch):
    snapshot = registry.snapshot("acme")
    candidate = replace(snapshot.instance, access_key="new")

    def fail_save():
        raise OSError("disk full")

    monkeypatch.setattr(registry, "save_to_file", fail_save)
    with pytest.raises(OSError):
        registry.commit_validated(candidate, expected=snapshot.instance)
    assert registry.validate_snapshot(snapshot) is snapshot.instance
    with pytest.raises(OSError):
        registry.remove_persisted("acme")
    assert registry.validate_snapshot(snapshot) is snapshot.instance
    registry.add(replace(snapshot.instance, access_key="someone-else"))
    with pytest.raises(ValueError, match="changed"):
        registry.commit_validated(candidate, expected=snapshot.instance)
    assert registry.get("acme").access_key == "someone-else"


def test_import_does_not_load_credentials_or_touch_state(tmp_path):
    config = tmp_path / "config"
    config.mkdir()
    (config / "instances.json").write_text(json.dumps({"instances": [{"name": "sentinel", "access_id": "fake", "access_key": "fake"}]}))
    env = {**os.environ, "SUMO_MCP_CONFIG_DIR": str(config), "SUMO_MCP_CACHE_DIR": str(tmp_path / "cache")}
    script = """
import logging
from sumologic_mcp.server import create_server
from sumologic_mcp.config import registry, state_paths
from sumologic_mcp.approval import _SIGNAL_DIR
assert registry.list_names() == []
assert _SIGNAL_DIR == str(state_paths.signals)
assert not any(isinstance(h, logging.FileHandler) for h in logging.getLogger().handlers)
assert len(create_server()._tool_manager._tools) == 184
"""
    subprocess.run([sys.executable, "-c", script], env=env, check=True, timeout=15)
    assert sorted(p.name for p in config.iterdir()) == ["instances.json"]
    assert not (tmp_path / "cache").exists()
    assert str(state_paths.signals) == approval._SIGNAL_DIR


async def test_stdio_server_initializes_and_shuts_down_with_isolated_state(tmp_path):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client
    config = tmp_path / "config"
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "sumologic_mcp.server"],
        env={"SUMO_MCP_CONFIG_DIR": str(config), "SUMO_MCP_CACHE_DIR": str(tmp_path / "cache"),
             "SUMO_MCP_APPROVAL_MODE": "enforce"},
    )
    with anyio.fail_after(10):
        async with stdio_client(params) as (read, write):
            async with ClientSession(read, write) as session:
                initialized = await session.initialize()
                assert initialized.serverInfo.name == "sumologic"
                assert len((await session.list_tools()).tools) == 184
                result = await session.call_tool("list_instances", {})
                assert json.loads(result.content[0].text)["data"] == []
    assert (config / "server.log").exists()


async def test_lifespan_closes_clients_even_if_task_shutdown_fails(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "CONFIG_DIR", tmp_path)
    monkeypatch.setattr(registry, "load_from_file", lambda: 0)
    monkeypatch.setattr(server, "sweep_stale_signals", lambda: 0)
    monkeypatch.setattr(server, "sweep_mirrors", lambda: 0)
    monkeypatch.setattr(server, "sweep_job_files", lambda: (0, []))
    monkeypatch.setattr(server, "shutdown_approvals", AsyncMock(side_effect=RuntimeError("test shutdown")))
    searches = AsyncMock()
    clients = AsyncMock()
    monkeypatch.setattr(server.search_manager, "shutdown", searches)
    monkeypatch.setattr(server, "close_clients", clients)
    with pytest.raises(RuntimeError, match="test shutdown"):
        async with server.server_lifespan(server.mcp):
            pass
    searches.assert_awaited_once()
    clients.assert_awaited_once()


async def test_shutdown_abandons_real_approval_worker_without_executing(monkeypatch, tmp_path):
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.enforce())
    monkeypatch.setattr(approval, "_SIGNAL_DIR", str(tmp_path))
    started = asyncio.Event()
    execute = AsyncMock()

    async def pending(**kwargs):
        started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(approval, "require_approval", pending)
    result = json.loads(await approval.submit_for_approval(tool_name="test", description="test", parameters={}, execute=execute))
    cid = result["data"]["correlation_id"]
    await asyncio.wait_for(started.wait(), 3)
    assert len(approval._workers) == 1
    await approval.shutdown_approvals()
    assert approval.pending_approvals[cid]["state"] == "abandoned"
    assert (tmp_path / f"sumo_approval_{cid}.json").exists()
    execute.assert_not_awaited()
    assert not approval._workers


async def test_shutdown_in_the_same_tick_as_submit_still_abandons(monkeypatch, tmp_path):
    """A worker created but not yet run when shutdown starts must still
    enter its coroutine so the entry is recorded as abandoned, not left
    pending without a signal file."""
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.enforce())
    monkeypatch.setattr(approval, "_SIGNAL_DIR", str(tmp_path))
    execute = AsyncMock()

    async def pending(**kwargs):
        await asyncio.Event().wait()

    monkeypatch.setattr(approval, "require_approval", pending)
    result = json.loads(await approval.submit_for_approval(tool_name="test", description="test", parameters={}, execute=execute))
    cid = result["data"]["correlation_id"]
    await approval.shutdown_approvals()  # no await between submit and shutdown
    assert approval.pending_approvals[cid]["state"] == "abandoned"
    assert (tmp_path / f"sumo_approval_{cid}.json").exists()
    execute.assert_not_awaited()
    assert not approval._workers


async def test_submit_refused_while_stopping(monkeypatch):
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.enforce())
    monkeypatch.setattr(approval, "_stopping", True)
    with pytest.raises(RuntimeError, match="stopping"):
        await approval.submit_for_approval(tool_name="test", description="test", parameters={}, execute=AsyncMock())


async def test_shutdown_blocks_a_decision_already_ready_on_the_loop(monkeypatch, tmp_path):
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.enforce())
    monkeypatch.setattr(approval, "_SIGNAL_DIR", str(tmp_path))
    ready = asyncio.get_running_loop().create_future()
    execute = AsyncMock()

    async def approve(**kwargs):
        await ready
        return {"decision": "approve", "approved": True, "correlation_id": kwargs["correlation_id"]}

    monkeypatch.setattr(approval, "require_approval", approve)
    result = json.loads(await approval.submit_for_approval(tool_name="test", description="test", parameters={}, execute=execute))
    cid = result["data"]["correlation_id"]
    await asyncio.sleep(0)  # worker is now waiting for a decision
    ready.set_result(None)  # enqueue its continuation ahead of shutdown's yield
    await approval.shutdown_approvals()
    execute.assert_not_awaited()
    assert approval.pending_approvals[cid]["state"] == "abandoned"
    assert (tmp_path / f"sumo_approval_{cid}.json").exists()
    assert not approval._workers


async def test_real_approval_task_executes_with_prepared_target(http, monkeypatch, tmp_path):
    """The worker is a task on this loop: it inherits the prepared
    invocation, executes through the shared client with the pinned
    credentials, and leaves no worker behind."""
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.enforce())
    monkeypatch.setattr(approval, "_SIGNAL_DIR", str(tmp_path))
    done = asyncio.Event()
    write_signal = approval._write_signal_file

    def finished(cid):
        try:
            write_signal(cid)
        finally:
            done.set()

    async def approve(**kwargs):
        return {"decision": "approve", "approved": True, "correlation_id": kwargs["correlation_id"]}

    monkeypatch.setattr(approval, "require_approval", approve)
    monkeypatch.setattr(approval, "_write_signal_file", finished)
    http[0]["handler"] = lambda req: httpx.Response(200, json={"id": "sa1"})
    result = await call("create_service_account", instance="acme", name="agent", email="agent@example.invalid", role_ids="r1")
    assert "action_result" not in result["data"]  # returned before the decision
    await asyncio.wait_for(done.wait(), 3)
    cid = result["data"]["correlation_id"]
    assert approval.pending_approvals[cid]["state"] == "completed"
    assert approval.pending_approvals[cid]["action_result"]["status"] == "success"
    assert len(http[1]) == 1 and http[1][0].method == "POST"
    assert http[1][0].headers["Authorization"] == httpx.BasicAuth("fake-acme", "fake-key")._auth_header
    await asyncio.sleep(0)  # let the worker's finally block run
    assert not approval._workers
    await approval.shutdown_approvals()


def test_server_rejects_write_tool_without_enforced_policy():
    from mcp.server.fastmcp import FastMCP
    unguarded = FastMCP("test")

    @unguarded.tool()
    async def broken():
        """[WRITE] A missing wrapper must prevent server startup."""

    with pytest.raises(RuntimeError, match="no enforced execution policy"):
        server.validate_write_policies(unguarded)
