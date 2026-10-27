"""Shared test-environment normalization.

The soft-tier confirmation gate (``check_confirmation``) and the
Teams-approval workflow both consult ``approval.mode``. The suite pins it
explicitly: AUTO by default, because tool-behavior tests exercise the tool,
not the gate. Tests OF the gates set enforce mode themselves (monkeypatch
``sumologic_mcp.approval.mode``), which overrides this autouse default for
their duration.

Before collection the environment is normalized to enforce, because
``create_server()`` parses ``SUMO_MCP_APPROVAL_MODE`` at import time. The
per-test mode is then pinned on the module object. A developer shell
must not be able to change what the suite exercises (2026-08-28: an ambient
bypass export once made an entire gate port "pass" without the gate ever
running).
"""

from __future__ import annotations

import os
import tempfile
import socket

import pytest
import httpx

# Hermetic state, set BEFORE any sumologic_mcp import (config.CONFIG_DIR
# binds at import time). Server imports are inert; tests that start its
# lifespan or write cache, signal, and search state still need private paths.
_TEST_STATE_DIR = tempfile.mkdtemp(prefix="sumologic-mcp-tests-")
os.environ["SUMO_MCP_CONFIG_DIR"] = os.path.join(_TEST_STATE_DIR, "config")
os.environ["SUMO_MCP_CACHE_DIR"] = os.path.join(_TEST_STATE_DIR, "cache")
os.environ["SUMO_MCP_APPROVAL_MODE"] = "enforce"


@pytest.fixture(autouse=True)
def _pin_auto_mode(monkeypatch):
    # create_server() parses SUMO_MCP_APPROVAL_MODE once at import and
    # publishes the result on approval.mode. Import the server BEFORE
    # pinning, or the first test in a session to import it would have its
    # pin overwritten with enforce mode (an order-dependent failure that
    # only showed when a single module ran on its own). Importing here also
    # settles the mcp package before the `http` fixture swaps
    # httpx.AsyncClient, which that package touches at import.
    import sumologic_mcp.server  # noqa: F401
    from sumologic_mcp import approval
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.auto_mode())


@pytest.fixture(autouse=True)
def _isolated_registry_and_network(monkeypatch):
    """Tool fakes now include real registrations: tenant binding is enforced
    before mocked API calls. Registry-specific tests can replace these.
    An incomplete HTTP fake must never fall through to the live network.
    """
    from sumologic_mcp.config import Instance, registry
    from sumologic_mcp import approval
    monkeypatch.setattr(registry, "_instances", {})
    monkeypatch.setattr(registry, "_revisions", {})
    monkeypatch.setattr(approval, "_stopping", False)
    monkeypatch.setattr(approval, "_workers", set())
    for name in ("acme", "globex", "initech", "umbrella", "tyrell", "acme-corp", "test", "test-inst", "a", "b", "c", "i", "good", "bad"):
        registry.add(Instance(name, f"fake-{name}", "fake-key", "us1", "https://sumo.invalid/api"))

    def deny_network(*args, **kwargs):
        raise AssertionError("Tests must mock HTTP; real socket connections are forbidden")

    monkeypatch.setattr(socket.socket, "connect", deny_network)


@pytest.fixture
async def http(monkeypatch):
    """Record real HTTPX requests with a configurable, network-free transport."""
    from sumologic_mcp import client
    original = httpx.AsyncClient
    observed = []
    routes = {"handler": lambda req: httpx.Response(200, json={})}

    def dispatch(req):
        observed.append(req)
        return routes["handler"](req)

    def factory(**kwargs):
        kwargs["transport"] = httpx.MockTransport(dispatch)
        return original(**kwargs)

    monkeypatch.setattr(httpx, "AsyncClient", factory)
    monkeypatch.setattr(client, "_clients", {})
    monkeypatch.setattr(client, "_transports", {})
    monkeypatch.setattr(client, "_pacers", type(client._pacers)())
    yield routes, observed
    await client.close_clients()


@pytest.fixture
def decisions(monkeypatch):
    """Keep real approval gates while controlling when their workers execute."""
    from sumologic_mcp import approval
    queued = []
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.enforce())
    monkeypatch.setattr(approval, "run_in_background", queued.append)
    monkeypatch.setattr(approval, "pending_approvals", {})
    monkeypatch.setattr(approval, "_pending_confirmations", {})

    async def approve(**kwargs):
        return {"decision": "approve", "approved": True, "correlation_id": kwargs["correlation_id"]}

    monkeypatch.setattr(approval, "require_approval", approve)
    yield queued
    for coro in queued:
        coro.close()
