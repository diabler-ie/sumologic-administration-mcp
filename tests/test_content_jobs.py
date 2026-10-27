"""The shared Content Library job poller (export, import, virtual folders)."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from sumologic_mcp import content_jobs
from sumologic_mcp.content_jobs import wait_for_content_job


def _fetch(*bodies):
    return AsyncMock(side_effect=list(bodies))


@pytest.fixture(autouse=True)
def _no_real_sleep(monkeypatch):
    monkeypatch.setattr(content_jobs, "POLL_INTERVAL", 1.0)
    monkeypatch.setattr(content_jobs, "TIMEOUT", 3.0)
    sleep = AsyncMock()
    monkeypatch.setattr(content_jobs.asyncio, "sleep", sleep)
    return sleep


@pytest.mark.parametrize("terminal", ["Success", "PartialSuccess", "Failed"])
async def test_returns_the_first_terminal_status_body(terminal) -> None:
    fetch = _fetch({"status": "InProgress"}, {"status": terminal, "statusMessage": "x"})
    out = await wait_for_content_job("acme", "/v2/content/1/export/j/status", what="Export job j", fetch=fetch)
    assert out == {"status": terminal, "statusMessage": "x"}
    assert fetch.await_count == 2
    assert fetch.await_args.args == ("acme", "GET", "/v2/content/1/export/j/status")


async def test_timeout_is_synthesized_with_a_message(_no_real_sleep) -> None:
    fetch = AsyncMock(return_value={"status": "InProgress"})
    out = await wait_for_content_job("acme", "/p/status", what="Import job j", fetch=fetch)
    assert out["status"] == "Timeout"
    assert out["message"] == "Import job j did not complete within 3.0s"
    assert fetch.await_count == 3  # polled every POLL_INTERVAL until TIMEOUT
    assert _no_real_sleep.await_count == 3


async def test_default_fetch_is_the_shared_client() -> None:
    with patch("sumologic_mcp.content_jobs.request_json", new=AsyncMock(return_value={"status": "Success"})) as rj:
        out = await wait_for_content_job("acme", "/p/status", what="job")
    assert out["status"] == "Success"
    rj.assert_awaited_once()
