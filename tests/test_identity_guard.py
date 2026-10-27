"""Identity capture / re-verification helpers (multi.py) and the tools that
adopted them in the 2026-09-03 review.

TOCTOU rule: IDs are per-instance, so a fan-out by bare ID can hit a different
object on every target, and approval is human-paced, so the object can change
while the card waits. The approver must see names; execution must re-check.
"""

from __future__ import annotations

import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from sumologic_mcp.multi import capture_identities, label_fetcher, verify_identity


def _labels(mapping: dict[str, str | None]):
    async def _fetch(target: str) -> str | None:
        value = mapping[target]
        if isinstance(value, Exception):
            raise value
        return value
    return _fetch


class TestCaptureIdentities:
    async def test_collects_one_label_per_target(self) -> None:
        labels, err = await capture_identities(
            ["a", "b"], _labels({"a": "Rule A", "b": "Rule B"}), what="rule R1",
        )
        assert err is None
        assert labels == {"a": "Rule A", "b": "Rule B"}

    async def test_missing_object_on_any_target_refuses_the_card(self) -> None:
        labels, err = await capture_identities(
            ["a", "b"], _labels({"a": "Rule A", "b": None}), what="rule R1",
        )
        assert labels == {}
        assert err is not None and "'b': rule R1 not found" in err
        assert "refusing to send a card" in err

    async def test_fetch_error_on_any_target_refuses_the_card(self) -> None:
        labels, err = await capture_identities(
            ["a", "b"], _labels({"a": "Rule A", "b": RuntimeError("HTTP 403 nope")}), what="rule R1",
        )
        assert labels == {}
        assert err is not None and "HTTP 403 nope" in err


class TestVerifyIdentity:
    async def test_matching_label_proceeds(self) -> None:
        assert await verify_identity(
            "a", _labels({"a": "Rule A"}), "Rule A", what="rule R1", tool_name="t",
        ) is None

    async def test_drifted_label_raises_not_executed(self) -> None:
        with pytest.raises(RuntimeError, match="NOT executed on 'a'.*Rule B.*Rule A"):
            await verify_identity(
                "a", _labels({"a": "Rule B"}), "Rule A", what="rule R1", tool_name="t",
            )

    async def test_vanished_is_reported_noop_for_deletes(self) -> None:
        out = await verify_identity(
            "a", _labels({"a": None}), "Rule A",
            what="rule R1", tool_name="delete_x", vanished_is_noop=True,
        )
        assert out is not None and out["status"] == "success"
        assert "nothing done" in out["message"]

    async def test_vanished_raises_for_updates(self) -> None:
        with pytest.raises(RuntimeError, match="no longer exists"):
            await verify_identity(
                "a", _labels({"a": None}), "Rule A", what="rule R1", tool_name="update_x",
            )


class TestLabelFetcher:
    async def test_404_is_none_and_200_extracts(self) -> None:
        missing = MagicMock(status_code=404)
        found = MagicMock(status_code=200)
        found.json.return_value = {"collector": {"name": "web-01"}}
        fetch = label_fetcher("/v1/collectors/1", lambda d: d.get("collector", {}).get("name"))
        with patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as req:
            req.side_effect = [missing, found]
            assert await fetch("a") is None
            assert await fetch("a") == "web-01"

    async def test_other_errors_raise_with_body(self) -> None:
        resp = MagicMock(status_code=403, text="forbidden body")
        resp.request.method = "GET"
        resp.request.url.path = "/v1/collectors/1"
        fetch = label_fetcher("/v1/collectors/1", lambda d: d.get("name"))
        with patch("sumologic_mcp.multi.request", new_callable=AsyncMock, return_value=resp):
            with pytest.raises(RuntimeError, match="HTTP 403.*forbidden body"):
                await fetch("a")


class TestAdoptingTools:
    """End-to-end through the registered tools (bypass is pinned ON by
    conftest, so multi_instance_write executes immediately)."""

    async def test_update_fer_refuses_when_name_drifted_after_card(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["update_fer"].fn
        card_time = MagicMock(status_code=200)
        card_time.json.return_value = {"name": "FER A"}
        apply_time = {"name": "FER B", "scope": "s", "parseExpression": "p", "enabled": True}
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock, return_value=card_time),
            patch("sumologic_mcp.tools.fer.request_json", new_callable=AsyncMock, return_value=apply_time),
            patch("sumologic_mcp.tools.fer.request", new_callable=AsyncMock) as put,
        ):
            out = json.loads(await fn(instance="acme", fer_id="000000000000ABCD", scope="new-scope"))

        envelope = out["data"]["action_result"]
        assert envelope["failed"] == 1
        assert "NOT executed on 'acme'" in envelope["errors"]["acme"]
        put.assert_not_awaited()  # no PUT reached the API

    async def test_update_fer_card_shows_names_and_changes(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["update_fer"].fn
        card_time = MagicMock(status_code=200)
        card_time.json.return_value = {"name": "FER A"}
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock, return_value=card_time),
            patch("sumologic_mcp.tools.fer.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            miw.return_value = "{}"
            await fn(instance="acme", fer_id="000000000000ABCD", enabled="false")
        params = miw.await_args.kwargs["parameters"]
        assert params["fer_names"] == {"acme": "FER A"}
        assert params["changes"] == {"enabled": False}

    async def test_update_fer_rejects_bad_boolean_before_any_lookup(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["update_fer"].fn
        with patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as req:
            out = json.loads(await fn(instance="acme", fer_id="000000000000ABCD", enabled="yes"))
        assert out["status"] == "error"
        assert 'must be "true", "false"' in out["message"]
        req.assert_not_awaited()

    async def test_update_user_rejects_bad_is_active(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["update_user"].fn
        out = json.loads(await fn(instance="acme", email="a@b.c", is_active="yes"))
        assert out["status"] == "error"
        assert "is_active" in out["message"]

    async def test_delete_fer_vanished_target_is_noop(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["delete_fer"].fn
        card_time = MagicMock(status_code=200)
        card_time.json.return_value = {"name": "FER A"}
        gone = MagicMock(status_code=404)
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as ident,
            patch("sumologic_mcp.tools.fer.request", new_callable=AsyncMock) as delete,
        ):
            ident.side_effect = [card_time, gone]
            out = json.loads(await fn(instance="acme", fer_id="000000000000ABCD"))
        envelope = out["data"]["action_result"]
        assert envelope["succeeded"] == 1
        assert "nothing done" in envelope["results"]["acme"]["message"]
        delete.assert_not_awaited()


# --- 2026-10-10: the legacy "probe the first target only when fanning out"
# tools moved onto capture_identities / verify_identity. Every target is
# labelled before the card, single-instance included; labels must agree;
# execution re-checks each target.


def _resp(status_code: int = 200, body: dict | None = None) -> MagicMock:
    resp = MagicMock(status_code=status_code, text="")
    resp.json.return_value = body if body is not None else {}
    resp.request = MagicMock()
    resp.request.method = "GET"
    resp.request.url.path = "/mock"
    return resp


# (tool, module, id kwargs, card parameter, label, GET body, drifted GET body)
_MIGRATED = [
    (
        "delete_rule_tuning_expression", "cse_rule_tuning",
        {"expression_id": "TUNING-EXPRESSION-84"}, "expression_name",
        "Exclude scanner", {"data": {"name": "Exclude scanner"}}, {"data": {"name": "Other TE"}},
    ),
    (
        "delete_match_list", "cse_match_lists",
        {"match_list_id": "123"}, "name",
        "corp_egress_ips", {"data": {"name": "corp_egress_ips"}}, {"data": {"name": "other_list"}},
    ),
    (
        "delete_custom_match_list_column", "cse_match_lists",
        {"column_id": "7"}, "name",
        "country_name", {"data": {"name": "country_name"}}, {"data": {"name": "other_col"}},
    ),
    (
        "delete_suppress_list", "cse_suppress_lists",
        {"suppress_list_id": "9"}, "name",
        "noisy_hosts", {"data": {"name": "noisy_hosts"}}, {"data": {"name": "other_list"}},
    ),
    (
        "delete_content", "scheduled_searches",
        {"content_id": "0000000000ABCDEF"}, "path",
        "/Library/Admin Recommended/x", {"path": "/Library/Admin Recommended/x"}, {"path": "/Library/y"},
    ),
]
_IDS = [m[0] for m in _MIGRATED]


class TestCaptureIdentitiesMustAgree:
    async def test_disagreeing_labels_are_refused(self) -> None:
        labels, err = await capture_identities(
            ["a", "b"], _labels({"a": "X", "b": "Y"}), what="thing 1", must_agree=True,
        )
        assert labels == {}
        assert err is not None and "DIFFERENT objects" in err and "'a': 'X'" in err

    async def test_agreeing_labels_pass(self) -> None:
        labels, err = await capture_identities(
            ["a", "b"], _labels({"a": "X", "b": "X"}), what="thing 1", must_agree=True,
        )
        assert err is None and labels == {"a": "X", "b": "X"}

    async def test_default_tolerates_disagreement(self) -> None:
        labels, err = await capture_identities(["a", "b"], _labels({"a": "X", "b": "Y"}), what="t")
        assert err is None and labels == {"a": "X", "b": "Y"}


class TestLegacyProbeToolsMigrated:
    @pytest.mark.parametrize("tool,module,kwargs,param,label,body,drifted", _MIGRATED, ids=_IDS)
    async def test_single_instance_card_names_object_and_apply_reverifies(
        self, tool, module, kwargs, param, label, body, drifted,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock, return_value=_resp(200, body)) as ident,
            patch(f"sumologic_mcp.tools.{module}.request", new_callable=AsyncMock, return_value=_resp(200)) as mutate,
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            await fn(instance="acme", **kwargs)
            k = miw.await_args.kwargs
            assert k["parameters"][param] == label
            assert label in k["action_summary"]
            assert ident.await_count == 1  # single instance is still captured
            outcome = await k["apply_one"]("acme")
        assert outcome["status"] == "success"
        assert ident.await_count == 2  # capture + apply-time re-check
        assert mutate.await_args.args[1] == "DELETE"

    @pytest.mark.parametrize("tool,module,kwargs,param,label,body,drifted", _MIGRATED, ids=_IDS)
    async def test_apply_refuses_when_label_drifted_after_card(
        self, tool, module, kwargs, param, label, body, drifted,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as ident,
            patch(f"sumologic_mcp.tools.{module}.request", new_callable=AsyncMock) as mutate,
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            ident.side_effect = [_resp(200, body), _resp(200, drifted)]
            await fn(instance="acme", **kwargs)
            with pytest.raises(RuntimeError, match="NOT executed on 'acme'"):
                await miw.await_args.kwargs["apply_one"]("acme")
        mutate.assert_not_awaited()

    @pytest.mark.parametrize("tool,module,kwargs,param,label,body,drifted", _MIGRATED, ids=_IDS)
    async def test_vanished_between_card_and_delete_is_noop(
        self, tool, module, kwargs, param, label, body, drifted,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as ident,
            patch(f"sumologic_mcp.tools.{module}.request", new_callable=AsyncMock) as mutate,
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            ident.side_effect = [_resp(200, body), _resp(404)]
            await fn(instance="acme", **kwargs)
            outcome = await miw.await_args.kwargs["apply_one"]("acme")
        assert outcome["status"] == "success" and "nothing done" in outcome["message"]
        mutate.assert_not_awaited()

    @pytest.mark.parametrize("tool,module,kwargs,param,label,body,drifted", _MIGRATED, ids=_IDS)
    async def test_fanout_refused_when_id_names_different_objects(
        self, tool, module, kwargs, param, label, body, drifted,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn

        async def per_target(target, method, path, **kw):
            return _resp(200, body if target == "acme" else drifted)

        with (
            patch("sumologic_mcp.multi.request", side_effect=per_target),
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            out = json.loads(await fn(instance="", instances="acme,globex", **kwargs))
        assert out["status"] == "error"
        assert "DIFFERENT objects" in out["message"]
        miw.assert_not_awaited()

    @pytest.mark.parametrize("tool,module,kwargs,param,label,body,drifted", _MIGRATED, ids=_IDS)
    async def test_fanout_refused_when_missing_on_one_target(
        self, tool, module, kwargs, param, label, body, drifted,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn

        async def per_target(target, method, path, **kw):
            return _resp(200, body) if target == "acme" else _resp(404)

        with (
            patch("sumologic_mcp.multi.request", side_effect=per_target),
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            out = json.loads(await fn(instance="", instances="acme,globex", **kwargs))
        assert out["status"] == "error"
        assert "'globex'" in out["message"] and "not found" in out["message"]
        miw.assert_not_awaited()


class TestToggleRuleEnabledMigrated:
    """toggle_rule_enabled resolves names through cse_rules' own
    _fetch_rule_name (request_json), so it is exercised separately."""

    _RULES = "sumologic_mcp.tools.cse_rules"

    async def test_single_instance_card_carries_rule_name(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["toggle_rule_enabled"].fn
        with (
            patch(f"{self._RULES}.request_json", new_callable=AsyncMock, return_value={"data": {"name": "Suspicious Logon"}}) as rj,
            patch(f"{self._RULES}.request", new_callable=AsyncMock, return_value=_resp(200, {})) as put,
            patch(f"{self._RULES}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            await fn(instance="acme", rule_id="MATCH-U00011", enabled=False)
            k = miw.await_args.kwargs
            assert k["parameters"]["rule_name"] == "Suspicious Logon"
            assert "Suspicious Logon" in k["action_summary"]
            outcome = await k["apply_one"]("acme")
        assert outcome == {"status": "success", "rule_name": "Suspicious Logon"}
        assert rj.await_count == 2
        assert put.await_args.args[1] == "PUT"

    async def test_apply_refuses_when_rule_renamed_after_card(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["toggle_rule_enabled"].fn
        with (
            patch(f"{self._RULES}.request_json", new_callable=AsyncMock) as rj,
            patch(f"{self._RULES}.request", new_callable=AsyncMock) as put,
            patch(f"{self._RULES}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            rj.side_effect = [{"data": {"name": "Suspicious Logon"}}, {"data": {"name": "Renamed"}}]
            await fn(instance="acme", rule_id="MATCH-U00011", enabled=True)
            with pytest.raises(RuntimeError, match="NOT executed on 'acme'"):
                await miw.await_args.kwargs["apply_one"]("acme")
        put.assert_not_awaited()

    async def test_fanout_refused_when_id_names_different_rules(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["toggle_rule_enabled"].fn

        async def per_target(target, method, path, **kw):
            return {"data": {"name": f"rule on {target}"}}

        with (
            patch(f"{self._RULES}.request_json", side_effect=per_target),
            patch(f"{self._RULES}.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            out = json.loads(await fn(instance="", instances="acme,globex", rule_id="MATCH-U00011", enabled=False))
        assert out["status"] == "error" and "DIFFERENT objects" in out["message"]
        miw.assert_not_awaited()


# --- 2026-10-10: hard-tier tools that sent a card with no identity at all.
# (tool, module, id kwargs, card parameter, label, GET body, drifted GET body, HTTP method, vanished is a no-op)
_UNCAPTURED = [
    (
        "delete_match_list_item", "cse_match_lists",
        {"item_id": "11"}, "item", "10.0.0.1 in corp_ips",
        {"data": {"value": "10.0.0.1", "listName": "corp_ips"}},
        {"data": {"value": "10.0.0.2", "listName": "corp_ips"}}, "DELETE", True,
    ),
    (
        "delete_suppress_list_item", "cse_suppress_lists",
        {"item_id": "12"}, "item", "scanner01 in noisy_hosts",
        {"data": {"value": "scanner01", "listName": "noisy_hosts"}},
        {"data": {"value": "scanner02", "listName": "noisy_hosts"}}, "DELETE", True,
    ),
    (
        "update_entity_criticality", "cse_entities",
        {"entity_id": "_ip-10.0.0.1", "criticality": "high"}, "entity", "10.0.0.1 [_ip]",
        {"data": {"name": "10.0.0.1", "entityType": "_ip"}},
        {"data": {"name": "10.0.0.9", "entityType": "_ip"}}, "PUT", False,
    ),
    (
        "update_entity_tags", "cse_entities",
        {"entity_id": "_hostname-web01", "tags": '["pci"]'}, "entity", "web01 [_hostname]",
        {"data": {"name": "web01", "entityType": "_hostname"}},
        {"data": {"name": "web02", "entityType": "_hostname"}}, "PUT", False,
    ),
    (
        "suppress_entity", "cse_entities",
        {"entity_id": "_ip-10.0.0.1"}, "entity", "10.0.0.1 [_ip]",
        {"data": {"name": "10.0.0.1", "entityType": "_ip"}},
        {"data": {"name": "10.0.0.9", "entityType": "_ip"}}, "PUT", False,
    ),
    (
        "update_insight_status", "cse_insights",
        {"insight_id": "INSIGHT-1", "status": "inprogress"}, "insight", "INSIGHT-1: Suspicious",
        {"data": {"readableId": "INSIGHT-1", "name": "Suspicious"}},
        {"data": {"readableId": "INSIGHT-1", "name": "Other"}}, "PUT", False,
    ),
]
_UNCAPTURED_IDS = [m[0] for m in _UNCAPTURED]
_U = "tool,module,kwargs,param,label,body,drifted,method,vanished_noop"


class TestUncapturedHardTierToolsAdopted:
    @pytest.mark.parametrize(_U, _UNCAPTURED, ids=_UNCAPTURED_IDS)
    async def test_card_names_object_and_apply_reverifies(
        self, tool, module, kwargs, param, label, body, drifted, method, vanished_noop,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock, return_value=_resp(200, body)) as ident,
            patch(f"sumologic_mcp.tools.{module}.request", new_callable=AsyncMock, return_value=_resp(200, {"ok": True})) as mutate,
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            await fn(instance="acme", **kwargs)
            k = miw.await_args.kwargs
            assert k["parameters"][param] == label
            assert label in k["action_summary"]
            assert ident.await_count == 1
            await k["apply_one"]("acme")
        assert ident.await_count == 2  # capture + apply-time re-check
        assert mutate.await_args.args[1] == method

    @pytest.mark.parametrize(_U, _UNCAPTURED, ids=_UNCAPTURED_IDS)
    async def test_apply_refuses_when_label_drifted_after_card(
        self, tool, module, kwargs, param, label, body, drifted, method, vanished_noop,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as ident,
            patch(f"sumologic_mcp.tools.{module}.request", new_callable=AsyncMock) as mutate,
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            ident.side_effect = [_resp(200, body), _resp(200, drifted)]
            await fn(instance="acme", **kwargs)
            with pytest.raises(RuntimeError, match="NOT executed on 'acme'"):
                await miw.await_args.kwargs["apply_one"]("acme")
        mutate.assert_not_awaited()

    @pytest.mark.parametrize(_U, _UNCAPTURED, ids=_UNCAPTURED_IDS)
    async def test_vanished_after_card(
        self, tool, module, kwargs, param, label, body, drifted, method, vanished_noop,
    ) -> None:
        """Deletes treat a vanished object as the intended end state; updates
        refuse, since there is nothing to apply the change to."""
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as ident,
            patch(f"sumologic_mcp.tools.{module}.request", new_callable=AsyncMock) as mutate,
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            ident.side_effect = [_resp(200, body), _resp(404)]
            await fn(instance="acme", **kwargs)
            apply_one = miw.await_args.kwargs["apply_one"]
            if vanished_noop:
                outcome = await apply_one("acme")
                assert outcome["status"] == "success" and "nothing done" in outcome["message"]
            else:
                with pytest.raises(RuntimeError, match="no longer exists"):
                    await apply_one("acme")
        mutate.assert_not_awaited()

    @pytest.mark.parametrize(_U, _UNCAPTURED, ids=_UNCAPTURED_IDS)
    async def test_fanout_refused_when_id_names_different_objects(
        self, tool, module, kwargs, param, label, body, drifted, method, vanished_noop,
    ) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools[tool].fn

        async def per_target(target, http_method, path, **kw):
            return _resp(200, body if target == "acme" else drifted)

        with (
            patch("sumologic_mcp.multi.request", side_effect=per_target),
            patch(f"sumologic_mcp.tools.{module}.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            out = json.loads(await fn(instance="", instances="acme,globex", **kwargs))
        assert out["status"] == "error" and "DIFFERENT objects" in out["message"]
        miw.assert_not_awaited()


class TestBulkDeleteMatchListItemsIdentity:
    _MOD = "sumologic_mcp.tools.cse_match_lists"

    @staticmethod
    def _item(value: str) -> MagicMock:
        return _resp(200, {"data": {"value": value, "listName": "corp_ips"}})

    async def test_card_lists_every_item_and_apply_reverifies_each(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["bulk_delete_match_list_items"].fn

        async def by_path(target, method, path, **kw):
            return self._item("10.0.0.1" if path.endswith("/11") else "10.0.0.2")

        with (
            patch("sumologic_mcp.multi.request", side_effect=by_path) as ident,
            patch(f"{self._MOD}.request", new_callable=AsyncMock, return_value=_resp(200)) as post,
            patch(f"{self._MOD}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            await fn(instance="acme", item_ids="11,12")
            k = miw.await_args.kwargs
            assert k["parameters"]["items"] == {"11": "10.0.0.1 in corp_ips", "12": "10.0.0.2 in corp_ips"}
            assert ident.call_count == 2
            outcome = await k["apply_one"]("acme")
        assert outcome == {"status": "success", "deleted": 2}
        assert ident.call_count == 4
        assert post.await_args.args[1] == "POST"
        assert post.await_args.kwargs["json"] == {"ids": ["11", "12"]}

    async def test_vanished_item_is_skipped_and_the_rest_deleted(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["bulk_delete_match_list_items"].fn
        calls = {"n": 0}

        async def by_path(target, method, path, **kw):
            calls["n"] += 1
            if path.endswith("/11") and calls["n"] > 2:
                return _resp(404)  # gone between card and execution
            return self._item("10.0.0.1" if path.endswith("/11") else "10.0.0.2")

        with (
            patch("sumologic_mcp.multi.request", side_effect=by_path),
            patch(f"{self._MOD}.request", new_callable=AsyncMock, return_value=_resp(200)) as post,
            patch(f"{self._MOD}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            await fn(instance="acme", item_ids="11,12")
            outcome = await miw.await_args.kwargs["apply_one"]("acme")
        assert outcome == {"status": "success", "deleted": 1, "skipped_absent": ["11"]}
        assert post.await_args.kwargs["json"] == {"ids": ["12"]}

    async def test_drifted_item_aborts_the_target_with_nothing_deleted(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["bulk_delete_match_list_items"].fn
        calls = {"n": 0}

        async def by_path(target, method, path, **kw):
            calls["n"] += 1
            if path.endswith("/12") and calls["n"] > 2:
                return self._item("10.9.9.9")
            return self._item("10.0.0.1" if path.endswith("/11") else "10.0.0.2")

        with (
            patch("sumologic_mcp.multi.request", side_effect=by_path),
            patch(f"{self._MOD}.request", new_callable=AsyncMock) as post,
            patch(f"{self._MOD}.multi_instance_write", new_callable=AsyncMock, return_value="{}") as miw,
        ):
            await fn(instance="acme", item_ids="11,12")
            with pytest.raises(RuntimeError, match="NOT executed on 'acme'.*item 12"):
                await miw.await_args.kwargs["apply_one"]("acme")
        post.assert_not_awaited()

    async def test_lookup_cap_refuses_oversized_batches_before_any_lookup(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["bulk_delete_match_list_items"].fn
        ids = ",".join(str(i) for i in range(151))  # 151 x 2 targets = 302 > 300
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as ident,
            patch(f"{self._MOD}.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            out = json.loads(await fn(instance="", instances="acme,globex", item_ids=ids))
        assert out["status"] == "error" and "300-lookup cap" in out["message"]
        ident.assert_not_awaited()
        miw.assert_not_awaited()

    async def test_missing_item_on_a_target_refuses_the_card(self) -> None:
        from sumologic_mcp.server import mcp

        fn = mcp._tool_manager._tools["bulk_delete_match_list_items"].fn

        async def by_path(target, method, path, **kw):
            return _resp(404) if path.endswith("/12") else self._item("10.0.0.1")

        with (
            patch("sumologic_mcp.multi.request", side_effect=by_path),
            patch(f"{self._MOD}.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            out = json.loads(await fn(instance="acme", item_ids="11,12"))
        assert out["status"] == "error" and "item 12" in out["message"] and "not found" in out["message"]
        miw.assert_not_awaited()
