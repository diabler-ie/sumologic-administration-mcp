"""Polling for the Content Library's asynchronous jobs.

Export, import and the virtual folder listings (``adminRecommended``,
``global``) all follow the same shape: a POST/GET returns a job id, the
caller polls ``.../{job_id}/status`` until it reports a terminal status,
then fetches ``.../{job_id}/result``. One loop, one timeout, one place to
tune them.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

from .client import request_json

POLL_INTERVAL = 2.0
TIMEOUT = 30.0

# Statuses the API reports once a job will not change again.
TERMINAL_STATUSES = frozenset({"Success", "PartialSuccess", "Failed"})

Fetch = Callable[..., Awaitable[dict[str, Any]]]


async def wait_for_content_job(
    instance: str,
    status_path: str,
    *,
    what: str,
    fetch: Fetch | None = None,
) -> dict[str, Any]:
    """Poll ``status_path`` until the job reaches a terminal status.

    Returns the final status body, so callers branch on ``status`` alone:
    ``Success``, ``PartialSuccess``, ``Failed``, or — synthesized here on
    timeout — ``Timeout`` with a ``message`` naming ``what``.

    ``fetch`` is the JSON GET to use (default: the shared client's
    ``request_json``, resolved at call time); tool modules pass their own
    ``request_json`` name so their existing patch points keep working.
    """
    get = fetch or request_json
    elapsed = 0.0
    while elapsed < TIMEOUT:
        data = await get(instance, "GET", status_path)
        if data.get("status", "") in TERMINAL_STATUSES:
            return data
        await asyncio.sleep(POLL_INTERVAL)
        elapsed += POLL_INTERVAL
    return {
        "status": "Timeout",
        "message": f"{what} did not complete within {TIMEOUT}s",
    }
