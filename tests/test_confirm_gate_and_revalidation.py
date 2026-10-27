"""The confirmation gate and identity revalidation on destructive tools.

Regression tests from the 2026-08-28 security-review port from qualys-mcp.
Three portable findings from that round-2 review land here:
(1) the @confirm_with_user soft tier was advisory only — it is now an
enforcing decorator: a server-side two-step confirm_token acknowledgement
injected into every soft-tier tool's signature (not authenticated human
approval; the Teams tier remains the human gate); (2) cache mirrors had
unbounded disk retention — now swept by age and total size (those tests
live in test_cache.py); (3) the
unbypassable destructive tools (delete_collector, delete_collectors_batch,
update_partition, decommission_partition) executed against bare IDs with no
identity captured at approval time and no revalidation at execution time
(TOCTOU) — they now put per-instance identity on the card and abort on
drift.

NOTE: tests here force enforce mode (the conftest default is auto) — the
gate must be live to be tested.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from sumologic_mcp.approval import ApprovalMode


@pytest.fixture(autouse=True)
def _enforce_mode(monkeypatch):
    """The confirmation gate must be live in every test here (overrides the
    conftest auto-mode default)."""
    monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.enforce())


@pytest.fixture(autouse=True)
def _isolated_cache(monkeypatch, tmp_path):
    monkeypatch.setenv("SUMO_MCP_CACHE_DIR", str(tmp_path / "cache"))


def _resp(status_code: int = 200, body: Any = None, text: str = "") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = body if body is not None else {}
    resp.text = text
    resp.request = MagicMock()
    resp.request.method = "GET"
    resp.request.url.path = "/mock"
    return resp


# ── Finding 1: the confirmation gate ─────────────────────────────────────


def _gate(**overrides):
    from sumologic_mcp.approval import check_confirmation

    kwargs = {
        "tool_name": "example_tool",
        "description": "Do the thing.",
        "parameters": {"a": 1, "instance": "acme"},
        "confirm_token": "",
    }
    kwargs.update(overrides)
    return check_confirmation(**kwargs)


class TestConfirmationGate:
    def test_first_call_issues_token_and_blocks(self) -> None:
        resp = json.loads(_gate())
        assert resp["status"] == "confirmation_required"
        assert resp["data"]["confirm_token"]
        assert resp["data"]["parameters"] == {"a": 1, "instance": "acme"}
        assert resp["data"]["expires_in_seconds"] == 600
        assert "NOT executed" in resp["message"]

    def test_valid_token_allows_exactly_once(self) -> None:
        token = json.loads(_gate())["data"]["confirm_token"]
        assert _gate(confirm_token=token) is None  # proceed
        replay = json.loads(_gate(confirm_token=token))  # single-use
        assert replay["status"] == "error"
        assert "single-use" in replay["message"]

    def test_token_bound_to_parameters(self) -> None:
        token = json.loads(_gate())["data"]["confirm_token"]
        drifted = json.loads(
            _gate(parameters={"a": 2, "instance": "acme"}, confirm_token=token)
        )
        assert drifted["status"] == "error"
        assert "different" in drifted["message"]

    def test_token_bound_to_tool(self) -> None:
        token = json.loads(_gate())["data"]["confirm_token"]
        wrong_tool = json.loads(_gate(tool_name="other_tool", confirm_token=token))
        assert wrong_tool["status"] == "error"

    def test_token_bound_to_identity_preview(self) -> None:
        preview = {"dashboard_id": {"a": "SOC Overview", "b": "SOC Overview"}}
        token = json.loads(_gate(preview=preview))["data"]["confirm_token"]
        drifted = json.loads(_gate(
            preview={"dashboard_id": {"a": "Replacement", "b": "Replacement"}},
            confirm_token=token,
        ))
        assert drifted["status"] == "error"
        assert "different" in drifted["message"]

    def test_token_expires(self) -> None:
        from sumologic_mcp import approval

        token = json.loads(_gate())["data"]["confirm_token"]
        approval._pending_confirmations[token]["created_at"] -= 601
        expired = json.loads(_gate(confirm_token=token))
        assert expired["status"] == "error"
        assert "expired" in expired["message"]

    def test_auto_mode_skips_gate(self, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.auto_mode())
        assert _gate() is None

    def test_secretish_parameters_redacted_in_echo(self) -> None:
        resp = json.loads(_gate(parameters={
            "name": "prod", "access_id": "suABC", "access_key": "hunter2",
        }))
        echoed = resp["data"]["parameters"]
        assert echoed["access_key"] == "[REDACTED]"
        assert echoed["access_id"] == "suABC"  # id is not the secret
        assert echoed["name"] == "prod"


class TestConfirmWithUserDecorator:
    """The decorator injects confirm_token and gates execution generically."""

    @staticmethod
    def _decorated(calls: list):
        from sumologic_mcp.approval import confirm_with_user
        from sumologic_mcp.util import write_tool

        @confirm_with_user
        @write_tool
        async def sample_tool(instance: str, name: str, access_key: str = "") -> str:
            """[WRITE] Sample. Requires confirmation before execution.

            Args:
                instance: target instance.
                name: a name.
                access_key: a secret.
            """
            calls.append((instance, name))
            return json.dumps({"status": "success"})

        return sample_tool

    async def test_two_phase_flow_and_no_write_without_token(self) -> None:
        calls: list = []
        tool = self._decorated(calls)

        first = json.loads(await tool(instance="acme", name="x"))
        assert first["status"] == "confirmation_required"
        assert calls == []  # the wrapped tool never ran

        second = json.loads(await tool(
            instance="acme", name="x",
            confirm_token=first["data"]["confirm_token"],
        ))
        assert second["status"] == "success"
        assert calls == [("acme", "x")]

    async def test_argument_drift_between_phases_refused(self) -> None:
        calls: list = []
        tool = self._decorated(calls)
        first = json.loads(await tool(instance="acme", name="x"))
        drifted = json.loads(await tool(
            instance="globex", name="x",  # different target!
            confirm_token=first["data"]["confirm_token"],
        ))
        assert drifted["status"] == "error"
        assert calls == []

    async def test_signature_and_docstring_carry_confirm_token(self) -> None:
        import inspect

        tool = self._decorated([])
        params = inspect.signature(tool).parameters
        assert "confirm_token" in params
        assert params["confirm_token"].default == ""
        assert "confirm_token" in (tool.__doc__ or "")
        assert getattr(tool, "_confirm_with_user", False)

    async def test_secret_argument_redacted_in_echo(self) -> None:
        tool = self._decorated([])
        first = json.loads(await tool(instance="acme", name="x", access_key="hunter2"))
        assert first["data"]["parameters"]["access_key"] == "[REDACTED]"
        # ...but the token still binds the real value: same args proceed.
        second = json.loads(await tool(
            instance="acme", name="x", access_key="hunter2",
            confirm_token=first["data"]["confirm_token"],
        ))
        assert second["status"] == "success"


class TestGateWiredIntoRealTools:
    def test_every_soft_tier_tool_exposes_confirm_token(self) -> None:
        """Sweep: every registered tool carrying the marker must expose the
        injected confirm_token parameter in its FastMCP arg model."""
        from sumologic_mcp.server import mcp

        soft = 0
        missing: list[str] = []
        for name, tool in mcp._tool_manager._tools.items():
            if not getattr(tool.fn, "_confirm_with_user", False):
                continue
            soft += 1
            if "confirm_token" not in tool.fn_metadata.arg_model.model_fields:
                missing.append(name)
        assert not missing, f"soft-tier tools without confirm_token: {missing}"
        assert soft >= 40, f"sweep saw only {soft} soft-tier tools — harness broken?"

    async def test_real_tool_first_call_is_gated(self) -> None:
        from sumologic_mcp.server import mcp

        tool = mcp._tool_manager._tools["create_rule_tuning_expression"]
        out = json.loads(await tool.fn(
            instance="acme", name="TE", expression="x = 'y'",
        ))
        assert out["status"] == "confirmation_required"


# ── Finding 3: TOCTOU identity capture + revalidation ────────────────────


COLLECTOR = {"collector": {"id": 12345, "name": "web-frontend-01"}}
PARTITION = {
    "id": "PT1", "name": "sec_record_audit", "retentionPeriod": 90,
    "isActive": True, "isCompliant": False, "isIncludedInDefaultSearch": True,
}

_COLL = "sumologic_mcp.tools.collectors"
_PART = "sumologic_mcp.tools.partitions"


def _collectors_tool(name: str):
    from sumologic_mcp.server import mcp
    return mcp._tool_manager._tools[name].fn


class TestDeleteCollectorRevalidation:
    async def test_identity_captured_on_card_and_delete_verified(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[
            _resp(200, COLLECTOR),  # pre-card capture
        ])
        monkeypatch.setattr(f"{_COLL}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_COLL}.multi_instance_write", miw)

        await _collectors_tool("delete_collector")(instance="acme", collector_id=12345)

        kwargs = miw.call_args.kwargs
        assert kwargs["parameters"]["collector_names"] == {"acme": "web-frontend-01"}

        # Execution revalidates, then deletes.
        req.side_effect = [
            _resp(200, COLLECTOR),  # revalidation GET
            _resp(200),             # DELETE
        ]
        outcome = await kwargs["apply_one"]("acme")
        assert outcome["status"] == "success"
        assert outcome["collector_name"] == "web-frontend-01"
        assert req.await_args_list[-1].args[1] == "DELETE"

    async def test_renamed_collector_aborts_delete(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[_resp(200, COLLECTOR)])
        monkeypatch.setattr(f"{_COLL}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_COLL}.multi_instance_write", miw)
        await _collectors_tool("delete_collector")(instance="acme", collector_id=12345)

        req.side_effect = [
            _resp(200, {"collector": {"id": 12345, "name": "REPURPOSED"}}),
        ]
        with pytest.raises(RuntimeError, match="NOT deleted"):
            await miw.call_args.kwargs["apply_one"]("acme")
        assert all(c.args[1] == "GET" for c in req.await_args_list)

    async def test_vanished_collector_is_a_noop_not_an_error(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[_resp(200, COLLECTOR)])
        monkeypatch.setattr(f"{_COLL}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_COLL}.multi_instance_write", miw)
        await _collectors_tool("delete_collector")(instance="acme", collector_id=12345)

        req.side_effect = [_resp(404, text="not found")]
        outcome = await miw.call_args.kwargs["apply_one"]("acme")
        assert outcome["status"] == "success"
        assert "no longer exists" in outcome["message"]

    async def test_unknown_collector_errors_before_any_card(self, monkeypatch) -> None:
        req = AsyncMock(return_value=_resp(404, text="not found"))
        monkeypatch.setattr(f"{_COLL}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_COLL}.multi_instance_write", miw)

        out = json.loads(
            await _collectors_tool("delete_collector")(instance="acme", collector_id=999)
        )
        assert out["status"] == "error"
        assert "not found" in out["message"]
        miw.assert_not_awaited()


class TestDeleteCollectorsBatchRevalidation:
    async def test_id_not_on_card_is_never_deleted(self, monkeypatch) -> None:
        """An ID absent at card time but present at execution is NOT covered
        by the approval — refuse it instead of deleting the newcomer."""
        req = AsyncMock(side_effect=[
            _resp(200, COLLECTOR),      # pre-card: id 12345 exists
            _resp(404, text="nope"),    # pre-card: id 777 absent
        ])
        monkeypatch.setattr(f"{_COLL}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_COLL}.multi_instance_write", miw)

        await _collectors_tool("delete_collectors_batch")(
            instance="acme", collector_ids="12345,777",
        )
        kwargs = miw.call_args.kwargs
        assert kwargs["parameters"]["collector_names"]["acme"] == {
            12345: "web-frontend-01", 777: None,
        }

        req.side_effect = [
            _resp(200, COLLECTOR),                                # 12345 revalidate
            _resp(200),                                           # 12345 DELETE
            _resp(200, {"collector": {"id": 777, "name": "NEW"}}),  # 777 appeared!
        ]
        outcome = await kwargs["apply_one"]("acme")
        assert [e["id"] for e in outcome["succeeded"]] == [12345]
        assert outcome["failed"][0]["id"] == 777
        assert "not covered" in outcome["failed"][0]["error"]

    async def test_all_ids_missing_everywhere_sends_no_card(self, monkeypatch) -> None:
        req = AsyncMock(return_value=_resp(404, text="nope"))
        monkeypatch.setattr(f"{_COLL}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_COLL}.multi_instance_write", miw)

        out = json.loads(await _collectors_tool("delete_collectors_batch")(
            instance="acme", collector_ids="1,2",
        ))
        assert out["status"] == "error"
        assert "nothing to delete" in out["message"]
        miw.assert_not_awaited()

    async def test_lookup_cap_bounds_the_card(self, monkeypatch) -> None:
        req = AsyncMock()
        monkeypatch.setattr(f"{_COLL}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_COLL}.multi_instance_write", miw)

        ids = ",".join(str(i) for i in range(1, 302))  # 301 ids x 1 instance
        out = json.loads(await _collectors_tool("delete_collectors_batch")(
            instance="acme", collector_ids=ids,
        ))
        assert out["status"] == "error"
        assert "split the batch" in out["message"]
        req.assert_not_awaited()
        miw.assert_not_awaited()


class TestPartitionRevalidation:
    async def test_decommission_aborts_on_rename(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[_resp(200, PARTITION)])
        monkeypatch.setattr(f"{_PART}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_PART}.multi_instance_write", miw)

        await _collectors_tool("decommission_partition")(
            instance="acme", partition_id="PT1",
        )
        kwargs = miw.call_args.kwargs
        assert kwargs["parameters"]["partition_names"] == {"acme": "sec_record_audit"}

        req.side_effect = [_resp(200, {**PARTITION, "name": "other_partition"})]
        with pytest.raises(RuntimeError, match="NOT decommissioned"):
            await kwargs["apply_one"]("acme")

    async def test_decommission_already_inactive_sends_no_card(self, monkeypatch) -> None:
        req = AsyncMock(return_value=_resp(200, {**PARTITION, "isActive": False}))
        monkeypatch.setattr(f"{_PART}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_PART}.multi_instance_write", miw)

        out = json.loads(await _collectors_tool("decommission_partition")(
            instance="acme", partition_id="PT1",
        ))
        assert out["status"] == "error"
        assert "already inactive" in out["message"]
        miw.assert_not_awaited()

    async def test_update_aborts_when_baseline_drifted(self, monkeypatch) -> None:
        """Someone else changed the retention between card and click — the
        approved change was computed against a stale baseline."""
        req = AsyncMock(side_effect=[_resp(200, PARTITION)])
        monkeypatch.setattr(f"{_PART}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_PART}.multi_instance_write", miw)

        await _collectors_tool("update_partition")(
            instance="acme", partition_id="PT1", retention_period=30,
        )
        kwargs = miw.call_args.kwargs
        assert kwargs["parameters"]["current_state"]["acme"]["retentionPeriod"] == 90

        req.side_effect = [_resp(200, {**PARTITION, "retentionPeriod": 400})]
        with pytest.raises(RuntimeError, match="NOT updated"):
            await kwargs["apply_one"]("acme")

    async def test_update_proceeds_on_stable_baseline(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[_resp(200, PARTITION)])
        monkeypatch.setattr(f"{_PART}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_PART}.multi_instance_write", miw)

        await _collectors_tool("update_partition")(
            instance="acme", partition_id="PT1", retention_period=30,
        )
        kwargs = miw.call_args.kwargs

        put_resp = _resp(200, {**PARTITION, "retentionPeriod": 30})
        req.side_effect = [_resp(200, PARTITION), put_resp]
        outcome = await kwargs["apply_one"]("acme")
        assert outcome["retentionPeriod"] == 30
        assert req.await_args_list[-1].args[1] == "PUT"


VIEW = {
    "id": "SV1", "indexName": "cse_signal_view",
    "retentionPeriod": 365, "timeZone": "Etc/UTC",
}
_SV = "sumologic_mcp.tools.scheduled_views"
_RULES = "sumologic_mcp.tools.cse_rules"


class TestScheduledViewRevalidation:
    async def test_disable_aborts_when_index_name_changed(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[_resp(200, VIEW)])
        monkeypatch.setattr(f"{_SV}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_SV}.multi_instance_write", miw)

        await _collectors_tool("disable_scheduled_view")(instance="acme", view_id="SV1")
        kwargs = miw.call_args.kwargs
        assert kwargs["parameters"]["index_names"] == {"acme": "cse_signal_view"}

        req.side_effect = [_resp(200, {**VIEW, "indexName": "other_view"})]
        with pytest.raises(RuntimeError, match="NOT disabled"):
            await kwargs["apply_one"]("acme")
        assert all(c.args[1] == "GET" for c in req.await_args_list)

    async def test_disable_proceeds_when_identity_stable(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[_resp(200, VIEW)])
        monkeypatch.setattr(f"{_SV}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_SV}.multi_instance_write", miw)
        await _collectors_tool("disable_scheduled_view")(instance="acme", view_id="SV1")

        req.side_effect = [_resp(200, VIEW), _resp(200)]
        outcome = await miw.call_args.kwargs["apply_one"]("acme")
        assert outcome["status"] == "success"
        assert outcome["index_name"] == "cse_signal_view"
        assert req.await_args_list[-1].args[1] == "DELETE"

    async def test_update_view_aborts_on_retention_baseline_drift(self, monkeypatch) -> None:
        req = AsyncMock(side_effect=[_resp(200, VIEW)])
        monkeypatch.setattr(f"{_SV}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_SV}.multi_instance_write", miw)

        await _collectors_tool("update_scheduled_view")(
            instance="acme", view_id="SV1", retention_period=30,
        )
        kwargs = miw.call_args.kwargs
        assert kwargs["parameters"]["current_state"]["acme"]["retentionPeriod"] == 365

        req.side_effect = [_resp(200, {**VIEW, "retentionPeriod": 30})]
        with pytest.raises(RuntimeError, match="NOT updated"):
            await kwargs["apply_one"]("acme")


class TestDeleteRuleIdentityAlways:
    async def test_single_instance_card_carries_rule_name(self, monkeypatch) -> None:
        """Identity capture is no longer fan-out-only: a single-instance
        delete_rule puts the rule's name on the card and re-verifies it at
        execution time."""
        rj = AsyncMock(return_value={"data": {"name": "Suspicious Logon"}})
        monkeypatch.setattr(f"{_RULES}.request_json", rj)
        req = AsyncMock(return_value=_resp(200))
        monkeypatch.setattr(f"{_RULES}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_RULES}.multi_instance_write", miw)

        await _collectors_tool("delete_rule")(instance="acme", rule_id="MATCH-U00011")

        kwargs = miw.call_args.kwargs
        assert kwargs["parameters"]["rule_name"] == "Suspicious Logon"
        assert "Suspicious Logon" in kwargs["action_summary"]

        outcome = await kwargs["apply_one"]("acme")
        assert outcome == {"status": "success", "rule_name": "Suspicious Logon"}
        assert rj.await_count == 2  # capture + apply-time re-verification

    async def test_apply_aborts_when_rule_name_drifted(self, monkeypatch) -> None:
        rj = AsyncMock(side_effect=[
            {"data": {"name": "Suspicious Logon"}},   # capture
            {"data": {"name": "Renamed Rule"}},       # apply-time check
        ])
        monkeypatch.setattr(f"{_RULES}.request_json", rj)
        req = AsyncMock()
        monkeypatch.setattr(f"{_RULES}.request", req)
        miw = AsyncMock(return_value="{}")
        monkeypatch.setattr(f"{_RULES}.multi_instance_write", miw)

        await _collectors_tool("delete_rule")(instance="acme", rule_id="MATCH-U00011")
        with pytest.raises(RuntimeError, match="NOT executed on 'acme'"):
            await miw.call_args.kwargs["apply_one"]("acme")
        req.assert_not_awaited()  # the DELETE never ran
