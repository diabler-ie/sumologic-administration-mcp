"""Unit tests for approval infrastructure."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import time
from typing import Any
from unittest.mock import AsyncMock, patch, MagicMock

import httpx
import pytest

import sumologic_mcp.server  # noqa: F401 — import before the http fixture patches httpx.AsyncClient
from sumologic_mcp import approval as approval_module
from sumologic_mcp.approval import (
    ApprovalMode,
    _decision_is_approved,
    configure_mode_from_env,
    watch_command,
    _write_signal_file,
    _signal_file_path,
    pending_approvals,
    sweep_stale_signals,
    submit_for_approval,
)


def _drop_coro(coro):
    """side_effect for run_in_background mocks — close the coroutine so it
    doesn't trigger a 'coroutine was never awaited' RuntimeWarning."""
    coro.close()
    return MagicMock()


# --- approval mode ---

class TestApprovalMode:
    """SUMO_MCP_APPROVAL_MODE is parsed once at server construction; the
    object it publishes is what every gate consults."""

    def test_default_is_enforce(self, monkeypatch) -> None:
        monkeypatch.delenv("SUMO_MCP_APPROVAL_MODE", raising=False)
        assert configure_mode_from_env() == ApprovalMode.enforce()
        assert not approval_module.mode.auto

    @pytest.mark.parametrize("value", ["auto", " AUTO ", "Auto"])
    def test_auto_with_non_default_registry(self, monkeypatch, value) -> None:
        # conftest points SUMO_MCP_CONFIG_DIR at a temp dir: CONFIG_DIR is non-default.
        monkeypatch.setenv("SUMO_MCP_APPROVAL_MODE", value)
        m = configure_mode_from_env()
        assert m.auto and m.name == "auto"
        assert m.source == "SUMO_MCP_APPROVAL_MODE=auto"
        assert approval_module.mode is m

    def test_auto_refuses_default_registry(self, monkeypatch) -> None:
        monkeypatch.setenv("SUMO_MCP_APPROVAL_MODE", "auto")
        monkeypatch.setattr(approval_module, "CONFIG_DIR", approval_module.DEFAULT_CONFIG_DIR)
        with pytest.raises(ValueError, match="default registry"):
            configure_mode_from_env()

    def test_auto_all_tenants_allows_default_registry(self, monkeypatch) -> None:
        monkeypatch.setenv("SUMO_MCP_APPROVAL_MODE", "auto-all-tenants")
        monkeypatch.setattr(approval_module, "CONFIG_DIR", approval_module.DEFAULT_CONFIG_DIR)
        m = configure_mode_from_env()
        assert m.auto and m.source.endswith("=auto-all-tenants")

    @pytest.mark.parametrize("alias_kind", ["parent", "symlink"])
    def test_auto_refuses_aliases_of_default_registry(self, monkeypatch, tmp_path, alias_kind) -> None:
        default = tmp_path / "default"
        default.mkdir()
        if alias_kind == "parent":
            alias = default / ".." / "default"
        else:
            alias = tmp_path / "alias"
            alias.symlink_to(default, target_is_directory=True)
        monkeypatch.setenv("SUMO_MCP_APPROVAL_MODE", "auto")
        monkeypatch.setattr(approval_module, "DEFAULT_CONFIG_DIR", default)
        monkeypatch.setattr(approval_module, "CONFIG_DIR", alias)
        with pytest.raises(ValueError, match="default registry"):
            configure_mode_from_env()

    @pytest.mark.parametrize("value", ["1", "true", "yes", "bypass", "off", "enforced"])
    def test_unknown_values_refuse_to_start(self, monkeypatch, value) -> None:
        monkeypatch.setenv("SUMO_MCP_APPROVAL_MODE", value)
        with pytest.raises(ValueError, match="is not one of"):
            configure_mode_from_env()

    def test_retired_bypass_variables_are_ignored(self, monkeypatch) -> None:
        """The two retired switches must not arm anything."""
        monkeypatch.delenv("SUMO_MCP_APPROVAL_MODE", raising=False)
        monkeypatch.setenv("SUMO_MCP_BYPASS_APPROVAL", "1")
        monkeypatch.setenv("SUMO_MCP_BYPASS_IRREVERSIBLE", "1")
        assert configure_mode_from_env() == ApprovalMode.enforce()


# --- watch_command ---

class TestWatchCommand:
    def test_format(self) -> None:
        cmd = watch_command("abc-123")
        assert "abc-123" in cmd
        assert cmd.startswith("while")
        assert "sleep 3" in cmd
        assert "cat" in cmd

    def test_contains_signal_path(self) -> None:
        cid = "test-cid"
        cmd = watch_command(cid)
        expected_path = _signal_file_path(cid)
        assert expected_path in cmd


# --- _write_signal_file ---

class TestWriteSignalFile:
    def setup_method(self) -> None:
        self._orig = dict(pending_approvals)

    def teardown_method(self) -> None:
        pending_approvals.clear()
        pending_approvals.update(self._orig)

    def test_writes_correct_json(self) -> None:
        cid = "test-signal-write"
        pending_approvals[cid] = {
            "tool_name": "delete_collector",
            # correlation_id included: the real workflow always stamps it
            # into the decision blob (verified 2026-08-27), and the signal
            # writer now derives `approved` via _decision_is_approved.
            "approval_result": {"approved": True, "decision": "approve", "correlation_id": cid},
            "action_result": {"status": "success"},
            "error": None,
        }
        _write_signal_file(cid)
        path = _signal_file_path(cid)
        try:
            with open(path) as f:
                data = json.load(f)
            assert data["correlation_id"] == cid
            assert data["tool_name"] == "delete_collector"
            assert data["approved"] is True
            assert data["decision"] == "approve"
            assert data["action_result"]["status"] == "success"
            assert data["error"] is None
        finally:
            os.unlink(path)

    def test_writes_error_state(self) -> None:
        cid = "test-signal-error"
        pending_approvals[cid] = {
            "tool_name": "delete_user",
            "approval_result": None,
            "action_result": None,
            "error": "Timeout waiting for approval",
        }
        _write_signal_file(cid)
        path = _signal_file_path(cid)
        try:
            with open(path) as f:
                data = json.load(f)
            assert data["approved"] is False
            assert data["decision"] == "error"
            assert data["error"] == "Timeout waiting for approval"
        finally:
            os.unlink(path)

    def test_private_perms_and_atomic_write(self, tmp_path, monkeypatch) -> None:
        """Signal files can carry a minted access key's secret: they must be
        0600 inside a 0700 dir (the temp root is world-readable /tmp on
        multi-user Linux), and written via tmp + atomic replace so the bash
        watcher never cats a half-written file."""
        sig_dir = tmp_path / "signals"
        monkeypatch.setattr("sumologic_mcp.approval._SIGNAL_DIR", str(sig_dir))
        cid = "test-signal-perms"
        pending_approvals[cid] = {
            "tool_name": "create_service_account_access_key",
            "approval_result": {"approved": True, "decision": "approve"},
            "action_result": {"status": "success", "access_key": {"key": "SECRET"}},
            "error": None,
        }
        _write_signal_file(cid)
        path = _signal_file_path(cid)
        assert os.path.exists(path)
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        assert stat.S_IMODE(os.stat(sig_dir).st_mode) == 0o700
        assert not os.path.exists(path + ".tmp")


# --- sweep_stale_signals ---

class TestSweepStaleSignals:
    def test_removes_old_keeps_new(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval._SIGNAL_DIR", str(tmp_path))

        old = tmp_path / "sumo_approval_old.json"
        new = tmp_path / "sumo_approval_new.json"
        unrelated = tmp_path / "other_file.json"
        old.write_text("{}")
        new.write_text("{}")
        unrelated.write_text("{}")

        now = time.time()
        os.utime(old, (now - 10 * 86400, now - 10 * 86400))  # 10 days old
        os.utime(new, (now - 1 * 86400, now - 1 * 86400))    # 1 day old

        removed = sweep_stale_signals(max_age_seconds=7 * 86400)

        assert removed == 1
        assert not old.exists()
        assert new.exists()
        assert unrelated.exists()  # non-matching prefix untouched

    def test_returns_zero_when_dir_empty(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval._SIGNAL_DIR", str(tmp_path))
        assert sweep_stale_signals() == 0

    def test_sweeps_orphaned_tmp_files(self, tmp_path, monkeypatch) -> None:
        """A crash between the tmp write and the atomic replace leaves a
        .json.tmp behind — the sweep must age those out too."""
        monkeypatch.setattr("sumologic_mcp.approval._SIGNAL_DIR", str(tmp_path))
        orphan = tmp_path / "sumo_approval_x.json.tmp"
        orphan.write_text("{")
        now = time.time()
        os.utime(orphan, (now - 10 * 86400, now - 10 * 86400))

        assert sweep_stale_signals(max_age_seconds=7 * 86400) == 1
        assert not orphan.exists()


# --- submit_for_approval ---

class TestSubmitForApproval:
    def setup_method(self) -> None:
        self._orig = dict(pending_approvals)

    def teardown_method(self) -> None:
        pending_approvals.clear()
        pending_approvals.update(self._orig)

    @pytest.fixture(autouse=True)
    def _enforce(self, monkeypatch):
        """These tests exercise the approval-card path (enforce mode); the
        conftest default is auto. Auto-mode behavior is covered in
        TestSubmitForApprovalAutoMode."""
        monkeypatch.setattr(approval_module, "mode", ApprovalMode.enforce())

    async def test_returns_correlation_id(self) -> None:
        execute = AsyncMock(return_value={"status": "success"})
        with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro):
            result = await submit_for_approval(
                tool_name="test_tool",
                description="Test description",
                parameters={"key": "value"},
                execute=execute,
            )
        parsed = json.loads(result)
        assert parsed["status"] == "success"
        assert "correlation_id" in parsed["data"]
        assert "watch_command" in parsed["data"]
        assert parsed["data"]["tool_name"] == "test_tool"

    async def test_creates_pending_entry(self) -> None:
        execute = AsyncMock(return_value={"status": "success"})
        with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro):
            result = await submit_for_approval(
                tool_name="test_tool",
                description="Desc",
                parameters={"p": 1},
                execute=execute,
            )
        parsed = json.loads(result)
        cid = parsed["data"]["correlation_id"]
        assert cid in pending_approvals
        entry = pending_approvals[cid]
        assert entry["tool_name"] == "test_tool"
        assert entry["parameters"]["p"] == 1
        assert entry["parameters"]["requested_arguments"] == {"p": 1}
        assert entry["approval_result"] is None
        assert entry["action_result"] is None

    async def test_response_extras_merged(self) -> None:
        execute = AsyncMock()
        with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro):
            result = await submit_for_approval(
                tool_name="t",
                description="d",
                parameters={},
                execute=execute,
                response_extras={"extra_key": "extra_val"},
            )
        parsed = json.loads(result)
        assert parsed["data"]["extra_key"] == "extra_val"

    async def test_custom_message(self) -> None:
        execute = AsyncMock()
        with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro):
            result = await submit_for_approval(
                tool_name="t",
                description="d",
                parameters={},
                execute=execute,
                response_message="Custom message here.",
            )
        parsed = json.loads(result)
        assert parsed["message"] == "Custom message here."

    async def test_entry_extras_merged(self) -> None:
        execute = AsyncMock()
        with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro):
            result = await submit_for_approval(
                tool_name="t",
                description="d",
                parameters={},
                execute=execute,
                entry_extras={"fetch_errors": ["err1"]},
            )
        parsed = json.loads(result)
        cid = parsed["data"]["correlation_id"]
        assert pending_approvals[cid]["fetch_errors"] == ["err1"]


# --- auto mode ---

class TestSubmitForApprovalAutoMode:
    """SUMO_MCP_APPROVAL_MODE=auto: the same pipeline, decided by _auto_decide
    inline, with the result returned in the response."""

    def setup_method(self) -> None:
        self._orig = dict(pending_approvals)

    def teardown_method(self) -> None:
        pending_approvals.clear()
        pending_approvals.update(self._orig)

    @pytest.fixture(autouse=True)
    def _auto(self, monkeypatch, tmp_path):
        monkeypatch.setattr(approval_module, "mode", ApprovalMode.auto_mode())
        monkeypatch.setattr(approval_module, "_SIGNAL_DIR", str(tmp_path))

    async def test_executes_inline_and_returns_result(self) -> None:
        executed = []

        async def _execute():
            executed.append("ran")
            return {"status": "success", "from": "auto"}

        with patch("sumologic_mcp.approval.run_in_background") as mock_bg:
            result = await submit_for_approval(
                tool_name="any_tool", description="d", parameters={},
                execute=_execute, response_extras={"instance": "acme"},
            )

        assert executed == ["ran"]
        mock_bg.assert_not_called()
        parsed = json.loads(result)
        assert parsed["status"] == "success"
        assert parsed["message"] == (
            "Auto-approved (SUMO_MCP_APPROVAL_MODE=auto): any_tool executed directly."
        )
        assert parsed["data"]["approval_mode"] == "auto"
        assert parsed["data"]["action_result"]["from"] == "auto"
        assert parsed["data"]["instance"] == "acme"
        assert "correlation_id" in parsed["data"]
        assert "watch_command" not in parsed["data"]

    async def test_same_pipeline_pending_entry_decision_and_signal_file(self, tmp_path) -> None:
        """Auto mode is an approver, not a skip: the pending entry carries an
        approve decision from the auto responder, the state reaches completed,
        and the signal file is written like a human-approved run."""
        async def _execute():
            return {"status": "success"}

        result = await submit_for_approval(
            tool_name="t", description="d", parameters={"p": 1}, execute=_execute,
        )
        cid = json.loads(result)["data"]["correlation_id"]
        entry = pending_approvals[cid]
        assert entry["state"] == "completed"
        assert entry["approval_mode"] == "auto"
        decision = entry["approval_result"]
        assert decision["decision"] == "approve" and decision["approved"] is True
        assert decision["correlation_id"] == cid
        assert decision["responder"] == "auto (SUMO_MCP_APPROVAL_MODE=auto)"
        signal = json.loads((tmp_path / f"sumo_approval_{cid}.json").read_text())
        assert signal["approved"] is True
        assert signal["action_result"]["status"] == "success"

    async def test_execution_failure_is_an_error_envelope(self) -> None:
        async def _execute():
            raise RuntimeError("boom")

        result = await submit_for_approval(
            tool_name="t", description="d", parameters={}, execute=_execute,
        )
        parsed = json.loads(result)
        assert parsed["status"] == "error"
        assert "boom" in parsed["message"]
        assert pending_approvals[parsed["data"]["correlation_id"]]["state"] == "failed"

    async def test_auto_mode_still_binds_and_claims_action(self) -> None:
        """The prepared-action binding runs under auto mode exactly as under
        a human approval: execute() sees an executing invocation, and the
        one-shot runner claim is consumed."""
        from sumologic_mcp.actions import current_invocation

        seen: list[Any] = []

        async def _execute():
            seen.append(current_invocation.get())
            return {"status": "success"}

        await submit_for_approval(
            tool_name="t", description="d",
            parameters={"collector_id": "C1"}, execute=_execute,
            target_names=["acme"],
        )
        assert len(seen) == 1 and seen[0] is not None
        assert seen[0].executing is True
        assert seen[0].tool_name == "t"
        assert [t.name for t in seen[0].targets] == ["acme"]

    async def test_enforce_mode_response_is_stamped_too(self, monkeypatch) -> None:
        monkeypatch.setattr(approval_module, "mode", ApprovalMode.enforce())
        with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro):
            result = await submit_for_approval(
                tool_name="t", description="d", parameters={}, execute=AsyncMock(),
            )
        parsed = json.loads(result)
        assert parsed["data"]["approval_mode"] == "enforce"
        assert "watch_command" in parsed["data"]
        assert "action_result" not in parsed["data"]


# --- multi_instance_write helper ---

class TestMultiInstanceWrite:
    """Verify the helper sends ONE approval card for an N-instance fan-out."""

    def setup_method(self) -> None:
        self._orig = dict(pending_approvals)

    def teardown_method(self) -> None:
        pending_approvals.clear()
        pending_approvals.update(self._orig)

    @pytest.fixture(autouse=True)
    def _enforce(self, monkeypatch):
        monkeypatch.setattr(approval_module, "mode", ApprovalMode.enforce())

    async def test_single_card_for_multi_instance_fanout(self) -> None:
        """Regression: the retired @with_approval decorator stacked under
        @multi_instance sent one card per target instance. N instances must
        not send N cards (docs/decisions.md § Approval workflow)."""
        from sumologic_mcp.multi import multi_instance_write

        async def _apply_one(name: str) -> dict[str, Any]:
            return {"status": "success", "instance": name}

        with patch("sumologic_mcp.approval.run_in_background", side_effect=_drop_coro) as mock_bg:
            result = await multi_instance_write(
                tool_name="fan_test",
                action_summary="fan_test(rule_id=X)",
                parameters={"rule_id": "X"},
                target_names=["acme", "globex", "initech", "umbrella", "tyrell"],
                apply_one=_apply_one,
            )

        # ONE background approval task — not 5.
        assert mock_bg.call_count == 1
        parsed = json.loads(result)
        assert "correlation_id" in parsed["data"]
        assert parsed["data"]["target_instances"] == [
            "acme", "globex", "initech", "umbrella", "tyrell",
        ]

    async def test_auto_mode_fans_out_inline(self, monkeypatch) -> None:
        """In auto mode the helper still fans out across all targets, inline."""
        from sumologic_mcp.multi import multi_instance_write

        monkeypatch.setattr(approval_module, "mode", ApprovalMode.auto_mode())
        called_with: list[str] = []

        async def _apply_one(name: str) -> dict[str, Any]:
            called_with.append(name)
            return {"status": "success"}

        with patch("sumologic_mcp.approval.run_in_background") as mock_bg:
            result = await multi_instance_write(
                tool_name="fan_test",
                action_summary="s",
                parameters={},
                target_names=["a", "b", "c"],
                apply_one=_apply_one,
            )

        mock_bg.assert_not_called()
        assert sorted(called_with) == ["a", "b", "c"]
        parsed = json.loads(result)
        # multi_apply envelope is visible inside data.action_result
        assert parsed["data"]["action_result"]["succeeded"] == 3
        assert parsed["data"]["approval_mode"] == "auto"
        assert parsed["data"]["target_instances"] == ["a", "b", "c"]


class TestSoftTierStamp:
    """Soft-tier tools through real MCP dispatch: auto mode executes and
    stamps the result; enforce mode returns the confirmation envelope."""

    async def test_auto_mode_executes_and_stamps_result(self, http, monkeypatch) -> None:
        monkeypatch.setattr(approval_module, "mode", ApprovalMode.auto_mode())
        http[0]["handler"] = lambda req: httpx.Response(200, json={"data": {"id": "ML1", "name": "egress"}})
        from sumologic_mcp.server import mcp
        result = await mcp.call_tool(
            "create_match_list", {"instance": "acme", "name": "egress", "target_column": "Ip"},
        )
        parsed = json.loads(result[0][0].text)
        assert parsed["status"] == "success"
        assert parsed["approval_mode"] == "auto"
        assert len(http[1]) == 1 and http[1][0].method == "POST"

    async def test_enforce_mode_returns_stamped_confirmation_and_writes_nothing(self, http, monkeypatch) -> None:
        monkeypatch.setattr(approval_module, "mode", ApprovalMode.enforce())
        from sumologic_mcp.server import mcp
        result = await mcp.call_tool(
            "create_match_list", {"instance": "acme", "name": "egress", "target_column": "Ip"},
        )
        parsed = json.loads(result[0][0].text)
        assert parsed["status"] == "confirmation_required"
        assert parsed["data"]["approval_mode"] == "enforce"
        assert parsed["data"]["confirm_token"]
        assert not http[1]


class TestDecisionConsistency:
    """Regression tests for the 2026-08-27 review finding (found on the
    qualys-mcp sibling, ported here): execution keyed on `approved` alone
    while polling keyed on `decision`, so a contradictory status payload
    (e.g. decision="decline" with approved=true) could execute even
    unbypassable actions. _decision_is_approved now demands full agreement."""

    CID = "11111111-2222-3333-4444-555555555555"

    def test_clean_approve_is_approved(self) -> None:
        assert _decision_is_approved(
            {"decision": "approve", "approved": True, "correlation_id": self.CID},
            self.CID,
        )

    def test_contradictory_decline_with_approved_true_refused(self) -> None:
        assert not _decision_is_approved(
            {"decision": "decline", "approved": True, "correlation_id": self.CID},
            self.CID,
        )

    def test_approve_without_approved_flag_refused(self) -> None:
        assert not _decision_is_approved({"decision": "approve"}, self.CID)
        assert not _decision_is_approved(
            {"decision": "approve", "approved": "yes"}, self.CID,  # truthy != True
        )

    def test_foreign_correlation_id_refused(self) -> None:
        assert not _decision_is_approved(
            {"decision": "approve", "approved": True, "correlation_id": "other"},
            self.CID,
        )

    def test_missing_correlation_id_refused(self) -> None:
        # Both terminal blob writers in the shared mcp-approval Logic App
        # stamp correlation_id (verified 2026-08-27), so a payload without
        # the echo is foreign or malformed — never executed.
        assert not _decision_is_approved(
            {"decision": "approve", "approved": True}, self.CID,
        )
