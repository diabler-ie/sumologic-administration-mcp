"""Spurious-error verification on tuning-expression writes.

The TE API shares the user-management API's habit of returning errors for
writes that applied — the "TE create 5xx may have succeeded" flake (e.g.
a 2026-05-14 500 on one org during a 38-instance fan-out, absent on
read-back that time, but the same shape has accompanied applied writes).
cse_rule_tuning.py now reads back actual state before reporting failure
on error shapes that don't prove rejection, mirroring tools/users.py.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sumologic_mcp.tools.cse_rule_tuning import (
    TE_NAME_MAX_LEN,
    _find_te_by_name,
    _reconcile_te_create,
    _reconcile_te_update,
    _te_name_error,
    _verify_te_absent,
)

HTTP_500 = "HTTP 500 on POST /sec/v1/rule-tuning-expressions: INTERNAL_SERVER_ERROR"

TE = {
    "id": "TUNING-EXPRESSION-84",
    "name": "Exclude LogicMonitor scans",
    "expression": 'user_username = "svc_logicmon"',
    "isGlobal": False,
    "ruleIds": ["THRESHOLD-S00097"],
    "exclude": True,
    "enabled": True,
    "description": "",
}


def _listing(items, truncated=False):
    return SimpleNamespace(items=items, truncated=truncated)


_MOD = "sumologic_mcp.tools.cse_rule_tuning"


@pytest.fixture(autouse=True)
def _no_delay():
    with patch(f"{_MOD}._VERIFY_DELAY_SECONDS", 0):
        yield


# --- _find_te_by_name ---


class TestFindTeByName:
    async def test_found(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([TE]))):
            found, problem = await _find_te_by_name("acme", TE["name"])
        assert found == TE
        assert problem is None

    async def test_absent_complete_listing(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([TE]))):
            found, problem = await _find_te_by_name("acme", "other name")
        assert found is None
        assert problem is None

    async def test_absent_truncated_listing_is_inconclusive(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([TE], truncated=True))):
            found, problem = await _find_te_by_name("acme", "other name")
        assert found is None
        assert "truncated" in problem

    async def test_listing_failure_is_inconclusive(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(side_effect=RuntimeError("boom"))):
            found, problem = await _find_te_by_name("acme", TE["name"])
        assert found is None
        assert "listing failed" in problem


# --- _reconcile_te_create ---


class TestReconcileTeCreate:
    async def test_found_matching_expression_is_applied(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([TE]))):
            created, err = await _reconcile_te_create(
                "acme", TE["name"], TE["expression"], HTTP_500,
            )
        assert created == TE
        assert err is None

    async def test_name_collision_different_expression_keeps_error(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([TE]))):
            created, err = await _reconcile_te_create(
                "acme", TE["name"], "something_else = true", HTTP_500,
            )
        assert created is None
        assert err.startswith(HTTP_500)
        assert "DIFFERENT expression" in err

    async def test_confirmed_absent_keeps_original_error(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([]))):
            created, err = await _reconcile_te_create(
                "acme", TE["name"], TE["expression"], HTTP_500,
            )
        assert created is None
        assert err == HTTP_500

    async def test_inconclusive_annotates_error(self) -> None:
        with patch(f"{_MOD}.paginate_cse", AsyncMock(side_effect=RuntimeError("boom"))):
            created, err = await _reconcile_te_create(
                "acme", TE["name"], TE["expression"], HTTP_500,
            )
        assert created is None
        assert err.startswith(HTTP_500)
        assert "inconclusive" in err


# --- _reconcile_te_update ---


class TestReconcileTeUpdate:
    INTENDED = {
        "name": TE["name"],
        "description": "",
        "expression": TE["expression"],
        "isGlobal": False,
        "ruleIds": ["THRESHOLD-S00097"],
        "exclude": True,
        "enabled": False,
    }

    async def test_matching_state_is_applied(self) -> None:
        current = dict(TE, enabled=False)
        with patch(f"{_MOD}.request_json", AsyncMock(return_value={"data": current})):
            actual, err = await _reconcile_te_update("acme", TE["id"], self.INTENDED, HTTP_500)
        assert actual == current
        assert err is None

    async def test_ruleids_excluded_from_comparison(self) -> None:
        # Drifted-empty ruleIds must not veto the verdict — the binding
        # verify/repair pass that runs next owns that field.
        current = dict(TE, enabled=False, ruleIds=[])
        with patch(f"{_MOD}.request_json", AsyncMock(return_value={"data": current})):
            actual, err = await _reconcile_te_update("acme", TE["id"], self.INTENDED, HTTP_500)
        assert actual == current
        assert err is None

    async def test_mismatched_state_keeps_error(self) -> None:
        # enabled stayed True → the PUT did not apply.
        with patch(f"{_MOD}.request_json", AsyncMock(return_value={"data": dict(TE)})):
            actual, err = await _reconcile_te_update("acme", TE["id"], self.INTENDED, HTTP_500)
        assert actual is None
        assert err == HTTP_500

    async def test_get_failure_is_inconclusive(self) -> None:
        with patch(f"{_MOD}.request_json", AsyncMock(side_effect=RuntimeError("boom"))):
            actual, err = await _reconcile_te_update("acme", TE["id"], self.INTENDED, HTTP_500)
        assert actual is None
        assert "inconclusive" in err


# --- _verify_te_absent ---


class TestVerifyTeAbsent:
    async def test_404_means_gone(self) -> None:
        resp = MagicMock(status_code=404)
        with patch(f"{_MOD}.request", AsyncMock(return_value=resp)):
            assert await _verify_te_absent("acme", TE["id"]) is True

    async def test_200_means_still_present(self) -> None:
        resp = MagicMock(status_code=200)
        with patch(f"{_MOD}.request", AsyncMock(return_value=resp)):
            assert await _verify_te_absent("acme", TE["id"]) is False

    async def test_5xx_is_inconclusive(self) -> None:
        resp = MagicMock(status_code=500)
        with patch(f"{_MOD}.request", AsyncMock(return_value=resp)):
            assert await _verify_te_absent("acme", TE["id"]) is None

    async def test_exception_is_inconclusive(self) -> None:
        with patch(f"{_MOD}.request", AsyncMock(side_effect=RuntimeError("boom"))):
            assert await _verify_te_absent("acme", TE["id"]) is None


# --- end-to-end through the registered tools ---


def _tool_text(result) -> str:
    content = result[0] if isinstance(result, tuple) else result
    if isinstance(content, list):
        content = content[0]
    return content.text


class TestCreateRecovery:
    async def test_create_500_verified_applied_reports_success(self) -> None:
        """POST 500s, the read-back finds the same name+expression →
        success annotated with verified_after_error, not a failure."""
        from sumologic_mcp.server import mcp

        post_resp = MagicMock(status_code=500, text="INTERNAL_SERVER_ERROR")
        post_resp.request = MagicMock()
        post_resp.request.method = "POST"
        post_resp.request.url.path = "/sec/v1/rule-tuning-expressions"

        with patch(f"{_MOD}.request", AsyncMock(return_value=post_resp)), \
             patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([TE]))), \
             patch(f"{_MOD}._verify_rule_bindings", AsyncMock(return_value=("", TE))):
            result = await mcp.call_tool("create_rule_tuning_expression", {
                "instance": "acme",
                "name": TE["name"],
                "expression": TE["expression"],
                "rule_ids": "THRESHOLD-S00097",
                "drift_verify_delay_seconds": 0,
            })

        parsed = json.loads(_tool_text(result))
        assert parsed["status"] == "success"
        assert parsed["data"]["data"]["id"] == TE["id"]
        assert "verified_after_error" in parsed["message"]
        assert "HTTP 500" in parsed["message"]

    async def test_create_500_confirmed_absent_stays_failure(self) -> None:
        from sumologic_mcp.server import mcp

        post_resp = MagicMock(status_code=500, text="INTERNAL_SERVER_ERROR")
        post_resp.request = MagicMock()
        post_resp.request.method = "POST"
        post_resp.request.url.path = "/sec/v1/rule-tuning-expressions"

        with patch(f"{_MOD}.request", AsyncMock(return_value=post_resp)), \
             patch(f"{_MOD}.paginate_cse", AsyncMock(return_value=_listing([]))):
            result = await mcp.call_tool("create_rule_tuning_expression", {
                "instance": "acme",
                "name": TE["name"],
                "expression": TE["expression"],
                "rule_ids": "THRESHOLD-S00097",
                "drift_verify_delay_seconds": 0,
            })

        parsed = json.loads(_tool_text(result))
        assert parsed["status"] == "error"
        assert "HTTP 500" in parsed["message"]

    async def test_create_explicit_400_stays_failure_without_readback(self) -> None:
        """A real validation rejection must not trigger verification."""
        from sumologic_mcp.server import mcp

        post_resp = MagicMock(status_code=400, text='{"errors":[{"message":"invalid expression"}]}')
        post_resp.request = MagicMock()
        post_resp.request.method = "POST"
        post_resp.request.url.path = "/sec/v1/rule-tuning-expressions"

        readback = AsyncMock(side_effect=AssertionError("read-back must not run for explicit 400s"))
        with patch(f"{_MOD}.request", AsyncMock(return_value=post_resp)), \
             patch(f"{_MOD}.paginate_cse", readback):
            result = await mcp.call_tool("create_rule_tuning_expression", {
                "instance": "acme",
                "name": TE["name"],
                "expression": TE["expression"],
                "rule_ids": "THRESHOLD-S00097",
                "drift_verify_delay_seconds": 0,
            })

        parsed = json.loads(_tool_text(result))
        assert parsed["status"] == "error"
        assert "invalid expression" in parsed["message"]
        readback.assert_not_called()


class TestUpdateRecovery:
    async def test_update_500_verified_applied_reports_success(self) -> None:
        from sumologic_mcp.server import mcp

        updated = dict(TE, enabled=False)
        put_resp = MagicMock(status_code=500, text="INTERNAL_SERVER_ERROR")
        put_resp.request = MagicMock()
        put_resp.request.method = "PUT"
        put_resp.request.url.path = f"/sec/v1/rule-tuning-expressions/{TE['id']}"

        async def fake_request(inst, method, path, **kwargs):
            assert method == "PUT"
            return put_resp

        # First GET feeds the merge; the reconcile GET then sees the
        # updated state.
        get_results = iter([{"data": dict(TE)}, {"data": updated}])

        async def fake_request_json(inst, method, path, **kwargs):
            return next(get_results)

        with patch(f"{_MOD}.request", side_effect=fake_request), \
             patch(f"{_MOD}.request_json", side_effect=fake_request_json), \
             patch(f"{_MOD}._verify_rule_bindings", AsyncMock(return_value=("", updated))):
            result = await mcp.call_tool("update_rule_tuning_expression", {
                "instance": "acme",
                "expression_id": TE["id"],
                "enabled": False,
                "drift_verify_delay_seconds": 0,
            })

        parsed = json.loads(_tool_text(result))
        assert parsed["status"] == "success"
        assert "verified_after_error" in parsed["message"]
        assert parsed["data"]["data"]["enabled"] is False

    async def test_update_500_state_unchanged_stays_failure(self) -> None:
        from sumologic_mcp.server import mcp

        put_resp = MagicMock(status_code=500, text="INTERNAL_SERVER_ERROR")
        put_resp.request = MagicMock()
        put_resp.request.method = "PUT"
        put_resp.request.url.path = f"/sec/v1/rule-tuning-expressions/{TE['id']}"

        with patch(f"{_MOD}.request", AsyncMock(return_value=put_resp)), \
             patch(f"{_MOD}.request_json", AsyncMock(return_value={"data": dict(TE)})):
            result = await mcp.call_tool("update_rule_tuning_expression", {
                "instance": "acme",
                "expression_id": TE["id"],
                "enabled": False,
                "drift_verify_delay_seconds": 0,
            })

        parsed = json.loads(_tool_text(result))
        assert parsed["status"] == "error"
        assert "HTTP 500" in parsed["message"]


class TestDeleteRecovery:
    async def test_delete_404_confirmed_absent_is_success(self) -> None:
        """The expression exists at card time and at the pre-delete
        re-check, the DELETE itself 404s, and the read-back confirms absence
        — the intended state holds, so report success (annotated), not
        failure."""
        from sumologic_mcp.server import mcp

        gets = iter([200, 200, 404])  # capture, apply-time re-check, read-back

        async def fake_request(inst, method, path, **kwargs):
            status = 404 if method == "DELETE" else next(gets)
            resp = MagicMock(status_code=status, text="not found" if status == 404 else "")
            resp.json.return_value = {"data": TE}
            resp.request = MagicMock()
            resp.request.method = method
            resp.request.url.path = path
            return resp

        async def fake_submit(*, execute, tool_name, **kwargs):
            action_result = await execute()
            return json.dumps({
                "status": "success",
                "data": {"tool_name": tool_name, "action_result": action_result},
            })

        with patch(f"{_MOD}.request", side_effect=fake_request), \
             patch("sumologic_mcp.multi.request", side_effect=fake_request), \
             patch("sumologic_mcp.multi.submit_for_approval", fake_submit):
            result = await mcp.call_tool("delete_rule_tuning_expression", {
                "instance": "acme",
                "expression_id": "TUNING-EXPRESSION-84",
            })

        parsed = json.loads(_tool_text(result))
        action = parsed["data"]["action_result"]
        assert action["succeeded"] == 1
        assert action["failed"] == 0
        assert "already absent" in action["results"]["acme"]["verified_after_error"]

    async def test_delete_404_but_still_present_stays_failure(self) -> None:
        from sumologic_mcp.server import mcp

        async def fake_request(inst, method, path, **kwargs):
            status = 404 if method == "DELETE" else 200
            resp = MagicMock(status_code=status, text="")
            resp.json.return_value = {"data": TE}
            resp.request = MagicMock()
            resp.request.method = method
            resp.request.url.path = path
            return resp

        async def fake_submit(*, execute, tool_name, **kwargs):
            action_result = await execute()
            return json.dumps({
                "status": "success",
                "data": {"tool_name": tool_name, "action_result": action_result},
            })

        with patch(f"{_MOD}.request", side_effect=fake_request), \
             patch("sumologic_mcp.multi.request", side_effect=fake_request), \
             patch("sumologic_mcp.multi.submit_for_approval", fake_submit):
            result = await mcp.call_tool("delete_rule_tuning_expression", {
                "instance": "acme",
                "expression_id": "TUNING-EXPRESSION-84",
            })

        parsed = json.loads(_tool_text(result))
        action = parsed["data"]["action_result"]
        assert action["succeeded"] == 0
        assert "HTTP 404" in action["errors"]["acme"]

    async def test_delete_already_absent_refuses_before_the_card(self) -> None:
        """An expression that is already gone at card time is a no-op the
        approver should never be asked about: no card, legible error."""
        from sumologic_mcp.server import mcp

        async def fake_request(inst, method, path, **kwargs):
            resp = MagicMock(status_code=404, text="not found")
            resp.request = MagicMock()
            resp.request.method = method
            resp.request.url.path = path
            return resp

        with patch(f"{_MOD}.request", side_effect=fake_request), \
             patch("sumologic_mcp.multi.request", side_effect=fake_request), \
             patch("sumologic_mcp.multi.submit_for_approval") as submit:
            result = await mcp.call_tool("delete_rule_tuning_expression", {
                "instance": "acme",
                "expression_id": "TUNING-EXPRESSION-84",
            })

        parsed = json.loads(_tool_text(result))
        assert parsed["status"] == "error"
        assert "not found" in parsed["message"]
        submit.assert_not_called()


# --- _te_name_error ---


class TestTeNameLength:
    """Sumo answers a >100-char TE name with an opaque 500 and writes nothing
    (seen on a 2026-09 fleet batch and again 2026-10); refuse it client-side."""

    def test_at_cap_is_allowed(self) -> None:
        assert _te_name_error("x" * TE_NAME_MAX_LEN) is None

    def test_short_name_is_allowed(self) -> None:
        assert _te_name_error("TICKET-1234 - short") is None

    def test_over_cap_is_refused_with_counts(self) -> None:
        msg = _te_name_error("x" * (TE_NAME_MAX_LEN + 2))
        assert msg is not None
        assert "102 characters" in msg
        assert "caps it at 100" in msg
        assert "at least 2 character" in msg
        assert "HTTP 500" in msg

    def test_hash_signs_are_not_the_problem(self) -> None:
        # The 2026-10-15 misdiagnosis: '#' in name/expression is fine.
        assert _te_name_error("TEST-B hash in name only (#EXT#)") is None

