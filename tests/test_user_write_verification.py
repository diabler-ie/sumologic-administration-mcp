"""Spurious-error verification on user writes.

Regression tests for the 2026-07-16 delete_user incident: 24/36 instances
returned `HTTP 400 {"code":"um1:unknown_error","message":""}` on
DELETE /v1/users/{id}, yet every deletion had applied. Same family as the
2026-07-15 update_user 500s (16/36 instances, all applied). users.py now
re-reads the user's actual state before reporting failure on error shapes
that don't prove the write was rejected.
"""

from __future__ import annotations

import json
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
import httpx

from sumologic_mcp.tools.users import (
    _error_warrants_verification,
    _reconcile_write_error,
    _verify_user_absent,
    _verify_user_present,
    _verify_user_state,
)

UM1_400 = (
    'HTTP 400: {"id":"OMOHU-3Z8NH-R1R0A",'
    '"errors":[{"code":"um1:unknown_error","message":""}]}'
)


# --- _error_warrants_verification ---

class TestErrorClassification:
    def test_um1_400_warrants(self) -> None:
        assert _error_warrants_verification(UM1_400)

    def test_500_warrants(self) -> None:
        assert _error_warrants_verification(
            "HTTP 500 on PUT /v1/users/0000000000C4005A: Internal Server Error"
        )

    def test_502_warrants(self) -> None:
        assert _error_warrants_verification("HTTP 502: Bad Gateway")

    def test_read_timeout_warrants(self) -> None:
        # httpx.ReadTimeout('') has an empty str(); callers fall back to
        # repr(e), which contains the class name.
        assert _error_warrants_verification("ReadTimeout('')")

    def test_connect_error_warrants(self) -> None:
        assert _error_warrants_verification("Connection reset by peer")

    def test_explicit_400_stays_failure(self) -> None:
        assert not _error_warrants_verification(
            'HTTP 400: {"errors":[{"code":"um1:duplicate_email",'
            '"message":"A user with this email already exists."}]}'
        )

    def test_404_stays_failure(self) -> None:
        assert not _error_warrants_verification("HTTP 404: user not found")

    def test_empty_string_stays_failure(self) -> None:
        assert not _error_warrants_verification("")


# --- read-back verifiers ---

class TestVerifyUserAbsent:
    async def test_404_means_gone(self) -> None:
        resp = MagicMock(status_code=404)
        with patch("sumologic_mcp.tools.users.request", AsyncMock(return_value=resp)):
            assert await _verify_user_absent("acme", "U1") is True

    async def test_200_means_still_present(self) -> None:
        resp = MagicMock(status_code=200)
        with patch("sumologic_mcp.tools.users.request", AsyncMock(return_value=resp)):
            assert await _verify_user_absent("acme", "U1") is False

    async def test_5xx_is_inconclusive(self) -> None:
        resp = MagicMock(status_code=500)
        with patch("sumologic_mcp.tools.users.request", AsyncMock(return_value=resp)):
            assert await _verify_user_absent("acme", "U1") is None

    async def test_exception_is_inconclusive(self) -> None:
        with patch("sumologic_mcp.tools.users.request", AsyncMock(side_effect=RuntimeError("boom"))):
            assert await _verify_user_absent("acme", "U1") is None


class TestVerifyUserPresent:
    async def test_found(self) -> None:
        with patch(
            "sumologic_mcp.tools.users.request_json",
            AsyncMock(return_value={"data": [{"id": "U1"}]}),
        ):
            assert await _verify_user_present("acme", "t@x.com") is True

    async def test_not_found(self) -> None:
        with patch(
            "sumologic_mcp.tools.users.request_json",
            AsyncMock(return_value={"data": []}),
        ):
            assert await _verify_user_present("acme", "t@x.com") is False

    async def test_exception_is_inconclusive(self) -> None:
        with patch(
            "sumologic_mcp.tools.users.request_json",
            AsyncMock(side_effect=RuntimeError("boom")),
        ):
            assert await _verify_user_present("acme", "t@x.com") is None


class TestVerifyUserState:
    EXPECTED = {
        "firstName": "Pat",
        "lastName": "Example",
        "isActive": False,
        "roleIds": ["R2", "R1"],
    }

    async def test_matching_state(self) -> None:
        current = dict(self.EXPECTED, roleIds=["R1", "R2"], email="t@x.com")
        with patch(
            "sumologic_mcp.tools.users.request_json",
            AsyncMock(return_value=current),
        ):
            # roleIds order-insensitive; extra fields on the user ignored
            assert await _verify_user_state("acme", "U1", self.EXPECTED) is True

    async def test_mismatched_state(self) -> None:
        current = dict(self.EXPECTED, isActive=True)
        with patch(
            "sumologic_mcp.tools.users.request_json",
            AsyncMock(return_value=current),
        ):
            assert await _verify_user_state("acme", "U1", self.EXPECTED) is False

    async def test_exception_is_inconclusive(self) -> None:
        with patch(
            "sumologic_mcp.tools.users.request_json",
            AsyncMock(side_effect=RuntimeError("boom")),
        ):
            assert await _verify_user_state("acme", "U1", self.EXPECTED) is None


# --- _reconcile_write_error ---

class TestReconcileWriteError:
    @pytest.fixture(autouse=True)
    def _no_delay(self):
        with patch("sumologic_mcp.tools.users._VERIFY_DELAY_SECONDS", 0):
            yield

    async def test_explicit_error_skips_verification(self) -> None:
        verify = AsyncMock()
        applied, err = await _reconcile_write_error(
            "acme", "delete_user", "HTTP 400: duplicate email", verify,
        )
        assert applied is False
        assert err == "HTTP 400: duplicate email"
        verify.assert_not_called()

    async def test_verified_applied_becomes_success(self) -> None:
        applied, err = await _reconcile_write_error(
            "acme", "delete_user", UM1_400, AsyncMock(return_value=True),
        )
        assert applied is True
        assert err is None

    async def test_verified_not_applied_keeps_error(self) -> None:
        applied, err = await _reconcile_write_error(
            "acme", "delete_user", UM1_400, AsyncMock(return_value=False),
        )
        assert applied is False
        assert err == UM1_400

    async def test_inconclusive_annotates_error(self) -> None:
        applied, err = await _reconcile_write_error(
            "acme", "delete_user", UM1_400, AsyncMock(return_value=None),
        )
        assert applied is False
        assert err.startswith(UM1_400)
        assert "inconclusive" in err


# --- end-to-end through the registered tool (bypass path) ---

def _tool_text(result) -> str:
    """Unwrap mcp.call_tool output: (content_list, structured) in current
    FastMCP, bare content list in older versions."""
    content = result[0] if isinstance(result, tuple) else result
    if isinstance(content, list):
        content = content[0]
    return content.text


class TestCreateUserRecovery:
    @pytest.fixture(autouse=True)
    def _valid_roles(self, http):
        def role(req):
            assert req.method == "GET" and "/v2/roles/" in req.url.path
            return httpx.Response(200, json={
                "id": req.url.path.rsplit("/", 1)[1], "name": "Analyst",
                "capabilities": ["viewCollectors"], "logAnalyticsFilter": "",
                "auditDataFilter": "", "securityDataFilter": "",
                "selectionType": "All", "selectedViews": [],
            })
        http[0]["handler"] = role

    async def test_create_500_verified_applied_reports_success(self) -> None:
        """POST 500s, but the read-back finds the user → success with
        verified_after_error, not a failure."""
        from sumologic_mcp.server import mcp

        from sumologic_mcp.tools import users as users_mod
        real_request_json = users_mod.request_json

        async def fake_srj(inst, method, path, **kwargs):
            if not path.startswith("/v1/users"):
                return await real_request_json(inst, method, path, **kwargs)
            if method == "POST":
                raise RuntimeError("HTTP 500 on POST /v1/users: Internal Server Error")
            assert method == "GET"
            return {"data": [{"id": "U1", "email": "t@x.com"}]}

        with patch("sumologic_mcp.tools.users.request_json", side_effect=fake_srj), \
             patch("sumologic_mcp.tools.users._VERIFY_DELAY_SECONDS", 0):
            result = await mcp.call_tool("create_user", {
                "instance": "acme",
                "email": "t@x.com",
                "first_name": "T",
                "last_name": "X",
                "role_ids": "R1",
            })

        parsed = json.loads(_tool_text(result))
        action = parsed["data"]["action_result"]
        assert action["status"] == "success"
        assert action["succeeded"] == ["acme"]
        assert action["failed"] == {}
        assert "HTTP 500" in action["verified_after_error"]["acme"]

    async def test_create_explicit_400_stays_failure(self) -> None:
        """A real validation rejection must not be laundered into a success."""
        from sumologic_mcp.server import mcp

        from sumologic_mcp.tools import users as users_mod
        real_request_json = users_mod.request_json

        async def fake_srj(inst, method, path, **kwargs):
            if not path.startswith("/v1/users"):
                return await real_request_json(inst, method, path, **kwargs)
            if method == "POST":
                raise RuntimeError("HTTP 400 on POST /v1/users: invalid role ID")
            raise AssertionError("verification GET should not run for explicit 400s")

        with patch("sumologic_mcp.tools.users.request_json", side_effect=fake_srj), \
             patch("sumologic_mcp.tools.users._VERIFY_DELAY_SECONDS", 0):
            result = await mcp.call_tool("create_user", {
                "instance": "acme",
                "email": "t@x.com",
                "first_name": "T",
                "last_name": "X",
                "role_ids": "BOGUS",
            })

        parsed = json.loads(_tool_text(result))
        action = parsed["data"]["action_result"]
        assert action["status"] == "partial"
        assert action["succeeded"] == []
        assert "invalid role ID" in action["failed"]["acme"]
        assert "verified_after_error" not in action


# --- delete_user: 404 on DELETE means already absent ---

async def _fake_submit_for_approval(*, execute, tool_name, **kwargs):
    """Run the execute callable directly, mirroring the auto-mode return shape.

    A direct stub keeps these tests on delete_user's execute path without
    the approval pipeline's pending entry and signal file.
    """
    action_result = await execute()
    return json.dumps({
        "status": "success",
        "data": {"tool_name": tool_name, "action_result": action_result},
    })


class TestDeleteUser404AlreadyAbsent:
    async def test_delete_404_confirmed_absent_is_success(self) -> None:
        """DELETE 404s and the read-back confirms absence — the intended
        state is achieved, so report success (annotated), not failure."""
        from sumologic_mcp.server import mcp

        async def fake_sr(inst, method, path, **kwargs):
            # DELETE and the read-back GET both 404: the user is gone.
            return MagicMock(status_code=404, text="user not found")

        with patch("sumologic_mcp.tools.users.submit_for_approval", _fake_submit_for_approval), \
             patch("sumologic_mcp.tools.users.request_json", AsyncMock(return_value={"id": "U1", "email": "t@x.com"})), \
             patch("sumologic_mcp.tools.users.request", side_effect=fake_sr):
            result = await mcp.call_tool("delete_user", {
                "instance": "acme",
                "user_id": "U1",
            })

        parsed = json.loads(_tool_text(result))
        action = parsed["data"]["action_result"]
        assert action["status"] == "success"
        assert action["succeeded"] == ["acme"]
        assert action["failed"] == {}
        assert "already absent" in action["verified_after_error"]["acme"]

    async def test_delete_404_but_user_still_present_stays_failure(self) -> None:
        """DELETE 404s yet the read-back still finds the user — the state
        is NOT what the caller asked for, so it must stay a failure."""
        from sumologic_mcp.server import mcp

        async def fake_sr(inst, method, path, **kwargs):
            if method == "DELETE":
                return MagicMock(status_code=404, text="user not found")
            found = MagicMock(status_code=200, text="")
            found.json.return_value = {"id": "U1", "email": "t@x.com"}
            return found

        with patch("sumologic_mcp.tools.users.submit_for_approval", _fake_submit_for_approval), \
             patch("sumologic_mcp.tools.users.request_json", AsyncMock(return_value={"id": "U1", "email": "t@x.com"})), \
             patch("sumologic_mcp.tools.users.request", side_effect=fake_sr):
            result = await mcp.call_tool("delete_user", {
                "instance": "acme",
                "user_id": "U1",
            })

        parsed = json.loads(_tool_text(result))
        action = parsed["data"]["action_result"]
        assert action["status"] == "partial"
        assert action["succeeded"] == []
        assert "HTTP 404" in action["failed"]["acme"]
