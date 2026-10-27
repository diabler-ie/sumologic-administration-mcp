"""Role assignment contracts through registered tools and HTTPX MockTransport."""
from __future__ import annotations

import json
from copy import deepcopy

import httpx
import pytest

from sumologic_mcp import approval


TOOLS = ["create_user", "update_user"]
TENANTS = ["acme", "globex"]
EMAIL = "analyst@example.invalid"
AUTH = {httpx.BasicAuth(f"fake-{tenant}", "fake-key")._auth_header: tenant for tenant in TENANTS}


def role(role_id):
    return {
        "id": role_id, "name": f"Analyst {role_id}",
        "capabilities": ["viewCollectors", "viewMonitorsV2"],
        "logAnalyticsFilter": "!_sourceCategory=restricted",
        "auditDataFilter": "_sourceCategory=audit",
        "securityDataFilter": "_sourceCategory=security",
        "selectionType": "Allow",
        "selectedViews": [{"viewName": "security"}, {"viewName": "audit"}],
        "description": "A role", "users": [], "createdAt": "2026-01-01T00:00:00Z",
    }


@pytest.fixture
def directory(http):
    data = {
        "roles": {tenant: {rid: role(rid) for rid in ("R1", "R2")} for tenant in TENANTS},
        "users": {tenant: {
            "id": "U1", "email": EMAIL, "firstName": "Existing", "lastName": "User",
            "isActive": True, "roleIds": ["OLD"],
        } for tenant in TENANTS},
        "role_failures": {},
    }

    def respond(req):
        tenant = AUTH[req.headers["Authorization"]]
        if "/v2/roles/" in req.url.path:
            assert req.method == "GET"  # consistency checks must never change roles
            rid = req.url.path.rsplit("/", 1)[1]
            if (tenant, rid) in data["role_failures"]:
                return httpx.Response(data["role_failures"][tenant, rid], json={"message": "test error"})
            found = data["roles"][tenant].get(rid)
            return httpx.Response(200, json=found) if found else httpx.Response(404)
        user = data["users"][tenant]
        if req.url.path == "/api/v1/users":
            if req.method == "GET":
                assert req.url.params["email"] == EMAIL
                return httpx.Response(200, json={"data": [user] if user else []})
            assert req.method == "POST"
            data["users"][tenant] = {"id": "U1", **json.loads(req.content)}
            return httpx.Response(201, json=data["users"][tenant])
        assert req.url.path == "/api/v1/users/U1"
        if req.method == "GET":
            return httpx.Response(200, json=user) if user else httpx.Response(404)
        assert req.method == "PUT"
        user.update(json.loads(req.content))
        return httpx.Response(200, json=user)

    http[0]["handler"] = respond
    return data


async def invoke(tool_name, **overrides):
    from sumologic_mcp.server import mcp
    arguments = {"instances": "acme,globex", "email": EMAIL, "role_ids": "R1,R2"}
    if tool_name == "create_user":
        arguments.update(first_name="New", last_name="Analyst")
    arguments.update(overrides)
    result = await mcp.call_tool(tool_name, arguments)
    return json.loads(result[0][0].text)


def writes(http):
    return [req for req in http[1] if req.method in {"POST", "PUT", "DELETE"}]


@pytest.mark.parametrize("tool", TOOLS)
async def test_consistent_roles_are_reviewed_and_assigned_on_every_target(http, directory, decisions, tool):
    # Membership, descriptions, timestamps, and set ordering may vary by org.
    for definition in directory["roles"]["globex"].values():
        definition["capabilities"].reverse()
        definition["selectedViews"].reverse()
        definition.update(users=["different-user"], description="Local text", createdAt="2026-09-01")
    result = await invoke(tool, role_ids="R1, R2,R1")
    cid = result["data"]["correlation_id"]
    parameters = approval.pending_approvals[cid]["parameters"]
    preview = parameters["role_definitions"]
    assert [r["id"] for r in preview] == ["R1", "R2"]
    assert parameters["instances"] == TENANTS
    assert preview[0] == {
        "id": "R1", "name": "Analyst R1", "capabilities": ["viewCollectors", "viewMonitorsV2"],
        "logAnalyticsFilter": "!_sourceCategory=restricted", "auditDataFilter": "_sourceCategory=audit",
        "securityDataFilter": "_sourceCategory=security", "selectionType": "Allow",
        "selectedViews": [{"viewName": "audit"}, {"viewName": "security"}],
    }
    assert not writes(http) and len(decisions) == 1
    # A benign edit while approval is pending must not invalidate it either.
    for roles in directory["roles"].values():
        for definition in roles.values():
            definition["capabilities"].reverse()
            definition["selectedViews"].reverse()
            definition.update(users=["someone-new"], modifiedAt="2026-09-17", description="Changed text")
    await decisions.pop()
    outcome = approval.pending_approvals[cid]["action_result"]
    assert outcome["status"] == "success" and outcome["succeeded"] == TENANTS
    assert len(writes(http)) == 2
    assert all(json.loads(req.content)["roleIds"] == ["R1", "R2"] for req in writes(http))
    assert len([r for r in http[1] if "/v2/roles/" in r.url.path]) == 8  # each ID/tenant, twice


DRIFT = [
    ("name", "Administrator"),
    ("capabilities", ["manageUsersAndRoles"]),
    ("logAnalyticsFilter", "*"),
    ("auditDataFilter", "*"),
    ("securityDataFilter", "*"),
    ("selectionType", "Deny"),
    ("selectedViews", [{"viewName": "private"}]),
]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("field,value", DRIFT)
async def test_any_role_permission_mismatch_refuses_the_whole_submission(http, directory, decisions, tool, field, value):
    directory["roles"]["globex"]["R2"][field] = value
    result = await invoke(tool)
    assert result["status"] == "error"
    assert all(s in result["message"] for s in ("R2", "acme", "globex", field, "inconsistent"))
    assert not decisions and not writes(http)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("field,value", DRIFT)
async def test_permission_drift_after_approval_prevents_assignment_on_that_target(http, directory, decisions, tool, field, value):
    result = await invoke(tool)
    cid = result["data"]["correlation_id"]
    original_preview = deepcopy(approval.pending_approvals[cid]["parameters"]["role_definitions"])
    directory["roles"]["globex"]["R2"][field] = value
    await decisions.pop()
    outcome = approval.pending_approvals[cid]["action_result"]
    assert outcome["status"] == "partial" and outcome["succeeded"] == ["acme"]
    assert all(s in outcome["failed"]["globex"] for s in ("R2", field, "changed after approval"))
    assert approval.pending_approvals[cid]["parameters"]["role_definitions"] == original_preview
    assert [AUTH[r.headers["Authorization"]] for r in writes(http)] == ["acme"]
    assert directory["users"]["globex"]["roleIds"] == ["OLD"]


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("status", [403, 404, 500])
async def test_unreadable_role_prevents_approval_and_writes(http, directory, decisions, tool, status):
    directory["role_failures"]["globex", "R2"] = status
    result = await invoke(tool)
    assert result["status"] == "error" and str(status) in result["message"]
    assert "globex" in result["message"] and "R2" in result["message"]
    assert not decisions and not writes(http)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("status", [403, 404, 500])
async def test_failed_role_recheck_never_enters_ambiguous_write_recovery(http, directory, decisions, tool, status):
    result = await invoke(tool, instance="acme", instances="")
    cid = result["data"]["correlation_id"]
    directory["role_failures"]["acme", "R2"] = status
    reads_before = len(http[1])
    await decisions.pop()
    outcome = approval.pending_approvals[cid]["action_result"]
    assert outcome["succeeded"] == [] and str(status) in outcome["failed"]["acme"]
    assert "verified_after_error" not in outcome
    assert all("/v2/roles/" in r.url.path for r in http[1][reads_before:])
    assert not writes(http)


@pytest.mark.parametrize("field,value", [
    ("id", "different-id"), ("name", ""), ("capabilities", None),
    ("logAnalyticsFilter", None), ("auditDataFilter", None), ("securityDataFilter", None),
    ("selectionType", "unknown"), ("selectedViews", [{"viewId": "unresolved"}]),
])
async def test_incomplete_role_definitions_fail_closed(http, directory, decisions, field, value):
    directory["roles"]["globex"]["R1"][field] = value
    result = await invoke("create_user")
    assert result["status"] == "error" and f"({field})" in result["message"]
    assert not decisions and not writes(http)


@pytest.mark.parametrize("tool", TOOLS)
@pytest.mark.parametrize("role_ids", [" ", " , ", "[]", "R1/../R2", "R1?other=true"])
async def test_invalid_or_empty_role_lists_are_rejected_before_lookup(http, directory, decisions, tool, role_ids):
    result = await invoke(tool, role_ids=role_ids)
    assert result["status"] == "error" and not http[1] and not decisions


@pytest.mark.parametrize("tool", TOOLS)
async def test_auto_mode_still_checks_consistency_and_revalidates(http, directory, decisions, monkeypatch, tool):
    from sumologic_mcp.approval import ApprovalMode
    monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.auto_mode())
    directory["roles"]["globex"]["R1"]["name"] = "Unexpected admin"
    assert (await invoke(tool))["status"] == "error" and not writes(http)
    directory["roles"]["globex"]["R1"]["name"] = "Analyst R1"
    http[1].clear()
    result = await invoke(tool)
    assert result["data"]["action_result"]["succeeded"] == TENANTS
    assert len([r for r in http[1] if "/v2/roles/" in r.url.path]) == 8
    assert not decisions


async def test_update_without_role_changes_preserves_each_users_current_roles(http, directory, decisions):
    directory["users"]["globex"]["roleIds"] = ["DIFFERENT-OLD"]
    directory["role_failures"] = {(t, r): 403 for t in TENANTS for r in ("R1", "R2")}
    result = await invoke("update_user", role_ids="", is_active="false")
    cid = result["data"]["correlation_id"]
    assert "role_definitions" not in approval.pending_approvals[cid]["parameters"]
    await decisions.pop()
    assert approval.pending_approvals[cid]["action_result"]["succeeded"] == TENANTS
    assert not any("/roles/" in r.url.path for r in http[1])
    assert directory["users"]["acme"]["roleIds"] == ["OLD"]
    assert directory["users"]["globex"]["roleIds"] == ["DIFFERENT-OLD"]


async def test_update_only_validates_roles_where_a_user_will_be_updated(http, directory, decisions):
    directory["users"]["globex"] = None
    directory["roles"]["globex"] = {}
    result = await invoke("update_user")
    cid = result["data"]["correlation_id"]
    assert approval.pending_approvals[cid]["parameters"]["instances"] == ["acme"]
    await decisions.pop()
    assert approval.pending_approvals[cid]["action_result"]["succeeded"] == ["acme"]
    assert all(AUTH[r.headers["Authorization"]] == "acme" for r in http[1] if "/roles/" in r.url.path)
