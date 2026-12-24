"""Gap-probe error surfacing in audit_tuning_expressions.

A non-404 probe failure (auth error, 500, rate limit) used to be swallowed
by a bare ``except`` alongside the expected true-gap 404, silently
undercounting missing-from-list ghosts. Non-404 failures are now reported
in ``gap_probe_errors`` with a warning, per the no-silent-no-ops rule.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sumologic_mcp.client import PaginatedResult


def _tool_text(result) -> str:
    content = result[0] if isinstance(result, tuple) else result
    if isinstance(content, list):
        content = content[0]
    return content.text


def _te(n: int) -> dict:
    return {
        "id": f"TUNING-EXPRESSION-{n}",
        "name": f"te {n}",
        "isGlobal": True,
        "ruleIds": [],
    }


async def _run_audit() -> dict:
    from sumologic_mcp.server import mcp

    result = await mcp.call_tool("audit_tuning_expressions", {
        "instance": "acme",
        "include_gap_probe": True,
    })
    return json.loads(_tool_text(result))["data"]


class TestGapProbeErrors:
    async def test_non_404_probe_failures_are_reported(self) -> None:
        """Gaps 2 and 3: 2 is a true gap (404), 3 hits a 500 — the 500 must
        surface in gap_probe_errors, not vanish into the ghost count."""
        listed = PaginatedResult(items=[_te(1), _te(4)], truncated=False)

        async def fake_request(inst, method, path, **kwargs):
            if path.endswith("/2"):
                return MagicMock(status_code=404, text="not found")
            resp = MagicMock(status_code=500, text="Internal Server Error")
            resp.request = MagicMock()
            return resp

        with patch("sumologic_mcp.tools.cse_rule_tuning.paginate_cse", AsyncMock(return_value=listed)), \
             patch("sumologic_mcp.tools.cse_rule_tuning.request", side_effect=fake_request):
            data = await _run_audit()

        assert data["gap_probe_attempted"] == 2
        assert data["missing_from_list_count"] == 0
        assert list(data["gap_probe_errors"]) == ["TUNING-EXPRESSION-3"]
        assert "HTTP 500" in data["gap_probe_errors"]["TUNING-EXPRESSION-3"]
        assert "unresolved" in data["warning"]

    async def test_clean_probe_has_no_error_keys(self) -> None:
        """All gaps 404 (true gaps) — no gap_probe_errors, no warning."""
        listed = PaginatedResult(items=[_te(1), _te(3)], truncated=False)
        resp_404 = MagicMock(status_code=404, text="not found")

        with patch("sumologic_mcp.tools.cse_rule_tuning.paginate_cse", AsyncMock(return_value=listed)), \
             patch("sumologic_mcp.tools.cse_rule_tuning.request", AsyncMock(return_value=resp_404)):
            data = await _run_audit()

        assert data["gap_probe_attempted"] == 1
        assert "gap_probe_errors" not in data
        assert "warning" not in data

    async def test_ghost_still_detected(self) -> None:
        """A gap ID that returns 200 with a body is a missing-from-list
        ghost, exactly as before the error-surfacing change."""
        listed = PaginatedResult(items=[_te(1), _te(3)], truncated=False)
        ghost_resp = MagicMock(status_code=200)
        ghost_resp.json.return_value = {"data": _te(2)}

        with patch("sumologic_mcp.tools.cse_rule_tuning.paginate_cse", AsyncMock(return_value=listed)), \
             patch("sumologic_mcp.tools.cse_rule_tuning.request", AsyncMock(return_value=ghost_resp)):
            data = await _run_audit()

        assert data["missing_from_list_count"] == 1
        assert data["missing_from_list"][0]["id"] == "TUNING-EXPRESSION-2"
        assert "gap_probe_errors" not in data


async def test_incomplete_list_cannot_establish_gaps() -> None:
    response = {"data": {"objects": [_te(1), _te(3)]}}
    with patch("sumologic_mcp.client.request_json", AsyncMock(return_value=response)), \
         patch("sumologic_mcp.tools.cse_rule_tuning.request", new_callable=AsyncMock) as probe:
        data = await _run_audit()
    assert data["total_expressions"] == 2
    assert data["truncated"] is True
    assert "data.total" in data["warning"]
    assert "skipped" in data["warning"]
    assert data["gap_probe_attempted"] == 0
    probe.assert_not_awaited()


async def test_missing_total_blocks_ghost_resolution_before_any_probe() -> None:
    from sumologic_mcp.tools.cse_rule_tuning import _resolve_ghost_tuning_expression

    response = {"data": {"objects": [_te(1), _te(3)]}}
    with patch("sumologic_mcp.client.request_json", AsyncMock(return_value=response)), \
         patch("sumologic_mcp.tools.cse_rule_tuning.request", new_callable=AsyncMock) as probe:
        with pytest.raises(RuntimeError, match="refusing ghost resolution"):
            await _resolve_ghost_tuning_expression("acme", "missing", {})
    probe.assert_not_awaited()
