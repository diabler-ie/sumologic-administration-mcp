"""Service account tools: registration and the Teams approval gate.

These tools mint machine identities and long-lived API credentials. In
enforce mode they always route through Teams approval; only the server-wide
testing mode (SUMO_MCP_APPROVAL_MODE=auto) auto-approves them — and even then
the pre-card identity capture and pre-mutation re-check still run.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sumologic_mcp import approval
from sumologic_mcp.approval import ApprovalMode


def _drop_coro(coro):
    """side_effect for run_in_background mocks — close the coroutine so it
    doesn't emit a 'coroutine was never awaited' warning."""
    coro.close()
    return MagicMock()


def _tool_fn(name: str):
    from sumologic_mcp.server import mcp
    return mcp._tool_manager._tools[name].fn


@pytest.fixture
def enforce(monkeypatch):
    monkeypatch.setattr(approval, "mode", ApprovalMode.enforce())


@pytest.fixture
def auto(monkeypatch, tmp_path):
    monkeypatch.setattr(approval, "mode", ApprovalMode.auto_mode())
    monkeypatch.setattr(approval, "_SIGNAL_DIR", str(tmp_path))


def test_service_account_tools_registered() -> None:
    from sumologic_mcp.server import mcp
    names = set(mcp._tool_manager._tools.keys())
    assert {
        "list_service_accounts",
        "create_service_account",
        "create_service_account_access_key",
        "delete_service_account",
    } <= names


async def test_create_service_account_routes_to_teams_in_enforce_mode(enforce) -> None:
    """In enforce mode create_service_account sends a card and must NOT
    execute the API call synchronously."""
    create = _tool_fn("create_service_account")

    with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro) as mock_bg:
        with patch("sumologic_mcp.tools.service_accounts.request_json") as mock_api:
            result = await create(
                instance="acme-corp",
                name="test-sa",
                email="sa@example.com",
                role_ids="000000000000ABCD",
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success"
    assert "correlation_id" in parsed["data"]      # routed to approval
    assert parsed["data"]["approval_mode"] == "enforce"
    assert "action_result" not in parsed["data"]   # nothing executed inline
    mock_bg.assert_called_once()                   # approval-card path ran
    mock_api.assert_not_called()                   # no synchronous execution


async def test_create_access_key_routes_to_teams_in_enforce_mode(enforce) -> None:
    """Same guarantee for minting an access key."""
    mint = _tool_fn("create_service_account_access_key")

    with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro) as mock_bg:
        with patch("sumologic_mcp.tools.service_accounts.request_json") as mock_api:
            result = await mint(
                instance="acme-corp",
                service_account_id="000000000FE20FE2",
                label="export harness",
                scopes="runLogSearch",
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success"
    assert "correlation_id" in parsed["data"]
    assert "action_result" not in parsed["data"]
    mock_bg.assert_called_once()
    mock_api.assert_not_called()


async def test_create_service_account_validates_required_args() -> None:
    """Missing required args fail fast with an error envelope — before any
    approval request is sent."""
    create = _tool_fn("create_service_account")
    with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro) as mock_bg:
        result = await create(instance="acme-corp", name="x", email="not-an-email", role_ids="r")
    parsed = json.loads(result)
    assert parsed["status"] == "error"
    mock_bg.assert_not_called()


async def test_delete_service_account_routes_to_teams_in_enforce_mode(enforce) -> None:
    """In enforce mode delete_service_account sends a card and must NOT
    execute the DELETE synchronously."""
    delete = _tool_fn("delete_service_account")

    # Identity-verify lookup runs before the gate; patch it so the test
    # doesn't need a live instance.
    fake_sa = {"id": "0000000000FE20FE", "name": "test-sa", "email": "sa@example.com"}

    with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro) as mock_bg:
        with patch("sumologic_mcp.tools.service_accounts.request_json", return_value=fake_sa):
            with patch("sumologic_mcp.tools.service_accounts.request") as mock_api:
                result = await delete(
                    instance="acme-corp",
                    service_account_id="0000000000FE20FE",
                    delete_content=True,
                )

    parsed = json.loads(result)
    assert parsed["status"] == "success"
    assert "correlation_id" in parsed["data"]
    assert "action_result" not in parsed["data"]
    mock_bg.assert_called_once()
    mock_api.assert_not_called()


async def test_create_service_account_auto_mode_executes_inline(auto) -> None:
    """SUMO_MCP_APPROVAL_MODE=auto runs the create through the same pipeline
    with an auto decision, inline, and the envelope says so."""
    create = _tool_fn("create_service_account")
    created = {"id": "0000000000AB12CD", "name": "test-sa", "email": "sa@example.com",
               "isActive": True, "roleIds": ["000000000000ABCD"]}

    with patch("sumologic_mcp.approval.run_in_background") as mock_bg:
        with patch(
            "sumologic_mcp.tools.service_accounts.request_json",
            AsyncMock(return_value=created),
        ) as mock_api:
            result = await create(
                instance="acme-corp",
                name="test-sa",
                email="sa@example.com",
                role_ids="000000000000ABCD",
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success"
    assert parsed["message"] == (
        "Auto-approved (SUMO_MCP_APPROVAL_MODE=auto): create_service_account executed directly."
    )
    assert parsed["data"]["approval_mode"] == "auto"
    assert "correlation_id" in parsed["data"]
    assert parsed["data"]["action_result"]["service_account"]["id"] == "0000000000AB12CD"
    mock_bg.assert_not_called()
    mock_api.assert_awaited_once()


async def test_delete_service_account_auto_mode_keeps_toctou_recheck(auto) -> None:
    """Under auto mode the pre-card identity lookup AND the pre-mutation
    identity re-check still run before the DELETE, and a drifted identity
    still refuses to execute."""
    delete = _tool_fn("delete_service_account")
    card_identity = {"id": "0000000000FE20FE", "name": "test-sa", "email": "sa@example.com"}
    drifted = MagicMock(status_code=200)
    drifted.json.return_value = {"name": "someone-else", "email": "other@example.com"}
    calls: list[tuple[str, str]] = []

    async def fake_standalone(inst, method, path, **kwargs):
        calls.append((method, path))
        return drifted

    with patch("sumologic_mcp.approval.run_in_background") as mock_bg:
        with patch(
            "sumologic_mcp.tools.service_accounts.request_json",
            AsyncMock(return_value=card_identity),
        ) as mock_lookup:
            with patch(
                "sumologic_mcp.tools.service_accounts.request",
                side_effect=fake_standalone,
            ):
                result = await delete(
                    instance="acme-corp",
                    service_account_id="0000000000FE20FE",
                )

    parsed = json.loads(result)
    assert parsed["message"].startswith("Auto-approved (SUMO_MCP_APPROVAL_MODE=auto)")
    mock_bg.assert_not_called()
    mock_lookup.assert_awaited_once()                       # pre-card identity capture ran
    assert calls == [("GET", "/v1/serviceAccounts/0000000000FE20FE")]  # re-check ran, DELETE did not
    action = parsed["data"]["action_result"]
    assert action["status"] == "error"
    assert "NOT executed" in action["message"]


async def test_delete_service_account_validates_required_args() -> None:
    """Missing required args fail fast with an error envelope — before any
    approval request is sent."""
    delete = _tool_fn("delete_service_account")
    with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro) as mock_bg:
        result = await delete(instance="acme-corp")  # missing service_account_id
    parsed = json.loads(result)
    assert parsed["status"] == "error"
    mock_bg.assert_not_called()
