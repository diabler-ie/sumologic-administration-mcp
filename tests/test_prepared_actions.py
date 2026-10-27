"""Behavioral contracts through MCP dispatch and a real HTTPX MockTransport.

The transport records every request; approval decisions are controlled without
bypassing the gates. No tool-level HTTP method is mocked in these tests.
"""
from __future__ import annotations

import asyncio
import json
from dataclasses import replace
from unittest.mock import AsyncMock

import httpx
import pytest

from sumologic_mcp import actions, approval, client
from sumologic_mcp.config import registry


async def call(tool_name, **arguments):
    from sumologic_mcp.server import mcp
    result = await mcp.call_tool(tool_name, arguments)
    return json.loads(result[0][0].text)


def changed_registration(name="acme"):
    registry.add(replace(registry.get(name), access_id="different-tenant", access_key="different-secret"))


async def test_pending_human_approval_refuses_rebound_tenant(http, decisions):
    result = await call("create_service_account", instance="acme", name="agent", email="agent@example.invalid", role_ids="r1")
    assert not http[1]
    cid = result["data"]["correlation_id"]
    changed_registration()
    await decisions.pop()
    assert not http[1]
    assert "registration changed" in approval.pending_approvals[cid]["error"]


async def test_matching_approval_executes_once_with_the_captured_credentials(http, decisions):
    http[0]["handler"] = lambda req: httpx.Response(200, json={"id": "sa1"})
    result = await call("create_service_account", instance="acme", name="agent", email="agent@example.invalid", role_ids="r1")
    cid = result["data"]["correlation_id"]
    await decisions.pop()
    assert len(http[1]) == 1
    assert http[1][0].headers["Authorization"] == httpx.BasicAuth("fake-acme", "fake-key")._auth_header
    assert approval.pending_approvals[cid]["action_result"]["status"] == "success"


async def test_soft_confirmation_cannot_expand_all_after_new_registration(http, decisions):
    args = dict(instances="all", name="rule", expression="true", score=1)
    first = await call("create_match_rule", **args)
    assert first["status"] == "confirmation_required" and not http[1]
    registry.add(replace(registry.get("acme"), name="new-customer", access_id="new-id"))
    second = await call("create_match_rule", **args, confirm_token=first["data"]["confirm_token"])
    assert second["status"] == "error" and not http[1]


async def test_soft_confirmation_rejects_alias_rotation_and_token_reuse(http, decisions):
    args = dict(instance="acme", name="rule", expression="true", score=1)
    first = await call("create_match_rule", **args)
    changed_registration()
    second = await call("create_match_rule", **args, confirm_token=first["data"]["confirm_token"])
    third = await call("create_match_rule", **args, confirm_token=first["data"]["confirm_token"])
    assert second["status"] == third["status"] == "error"
    assert not http[1]


async def test_soft_confirmation_executes_expected_fleet_only_once(http, decisions):
    http[0]["handler"] = lambda req: httpx.Response(200, json={"data": {"id": "MATCH-U1"}})
    args = dict(instances="acme,globex", name="rule", expression="true", score=1)
    first = await call("create_match_rule", **args)
    token = first["data"]["confirm_token"]
    result = await call("create_match_rule", **args, confirm_token=token)
    assert result["succeeded"] == 2 and len(http[1]) == 2
    assert (await call("create_match_rule", **args, confirm_token=token))["status"] == "error"
    assert len(http[1]) == 2


async def test_remove_confirmation_cannot_remove_a_replacement_registration(http, decisions):
    first = await call("remove_instance", name="acme")
    changed_registration()
    second = await call("remove_instance", name="acme", confirm_token=first["data"]["confirm_token"])
    assert second["status"] == "error"
    assert registry.get("acme").access_id == "different-tenant"
    assert not http[1]


async def test_registration_change_during_identity_preflight_prevents_submission(http, decisions):
    def respond(req):
        changed_registration()
        return httpx.Response(200, json={"id": "U1", "email": "original@example.invalid"})

    http[0]["handler"] = respond
    result = await call("delete_user", instance="acme", user_id="U1")
    assert result["status"] == "error" and "registration changed" in result["message"]
    assert not decisions
    assert [r.method for r in http[1]] == ["GET"]


@pytest.mark.parametrize("name,extra", [("delete_user", {"delete_content": True}), ("update_user", {"is_active": "false"})])
async def test_conflicting_user_selectors_never_reach_approval_or_mutation(http, decisions, name, extra):
    http[0]["handler"] = lambda req: httpx.Response(200, json={"id": "U2", "email": "actual@example.invalid"})
    result = await call(name, instance="acme", user_id="U2", email="different@example.invalid", **extra)
    assert result["status"] == "error"
    assert "Conflicting" in json.dumps(result)
    assert not decisions and all(req.method == "GET" for req in http[1])


@pytest.mark.parametrize("name,extra", [("delete_user", {}), ("update_user", {"is_active": "false"})])
async def test_user_identity_drift_after_card_refuses_mutation(http, decisions, name, extra):
    record = {"id": "U1", "email": "original@example.invalid", "isActive": True, "roleIds": []}
    http[0]["handler"] = lambda req: httpx.Response(200, json=record)
    result = await call(name, instance="acme", user_id="U1", **extra)
    cid = result["data"]["correlation_id"]
    record["email"] = "replacement@example.invalid"
    await decisions.pop()
    assert "identity changed" in json.dumps(approval.pending_approvals[cid]["action_result"])
    assert all(req.method == "GET" for req in http[1])


async def test_user_delete_approved_identity_succeeds(http, decisions):
    http[0]["handler"] = lambda req: httpx.Response(200, json={"id": "U1", "email": "actual@example.invalid"})
    result = await call("delete_user", instance="acme", user_id="U1", email="ACTUAL@example.invalid")
    cid = result["data"]["correlation_id"]
    assert approval.pending_approvals[cid]["parameters"]["email"] == "actual@example.invalid"
    await decisions.pop()
    assert [r.method for r in http[1]] == ["GET", "GET", "DELETE"]


def parser_routes(http):
    state = {"name": "Parser A", "version": 1, "type": "ParsersLibraryParser", "stanzas": "old", "localStanzas": "local"}

    def handler(req):
        return httpx.Response(200, json={"path": "/Parsers/Custom/Parser A"} if req.url.path.endswith("/path") else state)

    http[0]["handler"] = handler
    return state


async def test_parser_card_contains_full_changes_and_resolved_identity(http, decisions):
    parser_routes(http)
    result = await call("update_parser", instance="acme", parser_id="p1", name="Parser A", description="updated", version=1,
                        content="NEW LOGIC", local_stanzas="NEW LOCAL")
    cid = result["data"]["correlation_id"]
    card = approval.pending_approvals[cid]["parameters"]
    assert card["changes"]["content"] == "NEW LOGIC"
    assert card["changes"]["local_stanzas"] == "NEW LOCAL"
    assert card["parser_targets"]["acme"]["path"] == "/Parsers/Custom/Parser A"
    await decisions.pop()
    writes = [r for r in http[1] if r.method == "PUT"]
    assert len(writes) == 1
    assert json.loads(writes[0].content)["stanzas"] == card["changes"]["content"]


@pytest.mark.parametrize("name", ["delete_parser", "lock_parser", "unlock_parser", "update_parser"])
async def test_parser_identity_and_version_rechecked_after_approval(http, decisions, name):
    state = parser_routes(http)
    args = dict(instance="acme", parser_id="p1")
    if name == "update_parser":
        args.update(name="Parser A", description="updated", version=1)
    result = await call(name, **args)
    cid = result["data"]["correlation_id"]
    state["version"] = 2
    await decisions.pop()
    outcome = approval.pending_approvals[cid]["action_result"]
    assert outcome["failed"] == 1
    assert all(r.method == "GET" for r in http[1])


async def test_parser_missing_on_one_tenant_prevents_card(http, decisions):
    def handler(req):
        if req.headers["Authorization"] == httpx.BasicAuth("fake-globex", "fake-key")._auth_header:
            return httpx.Response(404)
        return httpx.Response(200, json={"path": "/Parsers/A"} if req.url.path.endswith("/path") else {"name": "A", "version": 1})
    http[0]["handler"] = handler
    result = await call("delete_parser", instance="acme", instances="acme,globex", parser_id="p1")
    assert result["status"] == "error" and not decisions
    assert all(r.method == "GET" for r in http[1])


async def test_broken_write_adapter_cannot_mutate_during_preparation(http):
    from sumologic_mcp.util import tool_safe, write_tool

    @tool_safe
    @write_tool
    async def broken(instance: str):
        """[WRITE] Deliberately missing its approval call."""
        await client.request(instance, "DELETE", "/v1/users/U1")
        return "{}"

    result = json.loads(await broken(instance="acme"))
    assert result["status"] == "error" and "before confirmation/approval" in result["message"]
    assert not http[1]


async def test_runner_is_single_use_and_parameters_are_detached():
    parameters = {"instance": "acme", "changes": {"value": 1}}
    action = actions.PreparedAction.prepare("test", parameters, policy="approval", ttl=10)
    parameters["changes"]["value"] = 2
    assert action.parameters()["changes"]["value"] == 1
    runner = actions.ActionRunner(action)
    execute = AsyncMock(return_value={"ok": True})
    results = await asyncio.gather(runner.run(execute), runner.run(execute), return_exceptions=True)
    assert sum(isinstance(r, ValueError) for r in results) == 1
    execute.assert_awaited_once()


async def test_runner_rejects_expiration_and_targets_outside_plan(http):
    action = actions.PreparedAction.prepare("test", {"instance": "acme"}, policy="approval", ttl=-1)
    execute = AsyncMock()
    with pytest.raises(ValueError, match="expired"):
        await actions.ActionRunner(action).run(execute)
    execute.assert_not_awaited()
    valid = actions.PreparedAction.prepare("test", {"instance": "acme"}, policy="approval", ttl=10)
    with pytest.raises(ValueError, match="outside the prepared"):
        await actions.ActionRunner(valid).run(lambda: client.request("globex", "DELETE", "/v1/users/U1"))
    assert not http[1]


async def test_request_uses_snapshot_after_atomic_validation(http, monkeypatch):
    invocation = actions.prepare_invocation("test", {"instance": "acme"})
    invocation = replace(invocation, executing=True)
    original = registry.validate_snapshot

    def validate_then_rotate(snapshot):
        inst = original(snapshot)
        changed_registration()
        return inst

    monkeypatch.setattr(registry, "validate_snapshot", validate_then_rotate)
    with actions.bind_invocation(invocation):
        await client.request("acme", "DELETE", "/v1/users/U1")
        with pytest.raises(ValueError, match="registration changed"):
            await client.request("acme", "DELETE", "/v1/users/U2")
    assert len(http[1]) == 1
    assert http[1][0].headers["Authorization"] == httpx.BasicAuth("fake-acme", "fake-key")._auth_header


def test_review_payload_redacts_nested_credentials_but_binds_them():
    a = actions.PreparedAction.prepare("test", {"config": '{"password":"ONE"}'}, policy="approval", ttl=10)
    b = actions.PreparedAction.prepare("test", {"config": '{"password":"TWO"}'}, policy="approval", ttl=10)
    assert "ONE" not in a.parameters_json and "TWO" not in b.parameters_json
    assert a.fingerprint != b.fingerprint


@pytest.mark.parametrize("failure", ["http", "transport"])
async def test_workflow_failure_never_persists_signed_url(http, monkeypatch, caplog, tmp_path, failure):
    monkeypatch.setattr(approval, "mode", approval.ApprovalMode.enforce())
    monkeypatch.setenv("MCP_APPROVAL_WORKFLOW_URL", "https://approval.invalid/invoke?sig=FAKE-SECRET")
    monkeypatch.setenv("MCP_APPROVAL_STATUS_URL", "https://approval.invalid/status?sig=FAKE-STATUS")
    monkeypatch.setenv("MCP_APPROVAL_TEAMS_CHANNEL_URL", "https://teams.invalid/channel")
    monkeypatch.setattr(approval, "_SIGNAL_DIR", str(tmp_path))
    pending = []
    monkeypatch.setattr(approval, "run_in_background", pending.append)
    def fail(req):
        if failure == "transport":
            raise httpx.ConnectError(f"Could not connect to {req.url}", request=req)
        return httpx.Response(500)
    http[0]["handler"] = fail
    result = json.loads(await approval.submit_for_approval(tool_name="test", description="test", parameters={}, execute=AsyncMock()))
    await pending.pop()
    cid = result["data"]["correlation_id"]
    assert "FAKE-SECRET" not in caplog.text
    assert "FAKE-SECRET" not in json.dumps(approval.pending_approvals[cid])
    assert "FAKE-SECRET" not in (tmp_path / f"sumo_approval_{cid}.json").read_text()
