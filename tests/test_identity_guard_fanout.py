"""Fan-out identity guards and silent-no-op closures.

Regression tests from the 2026-09-03 review that no module-specific file
covers: the identity-guard mechanism and its end-to-end refusals, collector
fan-out by name, notification-type routing, folder fail-closed, error-body
preservation, secret handling, and small silent-no-op closures.
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from sumologic_mcp.approval import ApprovalMode


def _tool_fn(name: str):
    from sumologic_mcp.server import mcp
    return mcp._tool_manager._tools[name].fn


def _resp(status_code: int = 200, body: Any = None, text: str = "") -> MagicMock:
    r = MagicMock()
    r.status_code = status_code
    r.json.return_value = body if body is not None else {}
    r.text = text or json.dumps(body or {})
    r.request.method = "PUT"
    r.request.url.path = "/x"
    return r


class TestCreateScheduledSearchNotificationValidation:
    async def test_unknown_notification_type_is_an_error_not_email(self) -> None:
        fn = _tool_fn("create_scheduled_search")
        with patch("sumologic_mcp.tools.scheduled_searches.request_json", new_callable=AsyncMock) as rj:
            out = json.loads(await fn(
                instance="acme", name="n", query="*", time_range="-15m",
                cron_expression="0 */15 * * * ? *", notification_type="cse",
            ))
        assert out["status"] == "error"
        assert "'cse'" in out["message"] and "cse_signal" in out["message"]
        rj.assert_not_awaited()

    async def test_email_without_recipients_is_an_error(self) -> None:
        fn = _tool_fn("create_scheduled_search")
        with patch("sumologic_mcp.tools.scheduled_searches.request_json", new_callable=AsyncMock) as rj:
            out = json.loads(await fn(
                instance="acme", name="n", query="*", time_range="-15m",
                cron_expression="0 */15 * * * ? *",
            ))
        assert out["status"] == "error"
        assert "email_recipients is required" in out["message"]
        rj.assert_not_awaited()

    async def test_webhook_without_id_is_an_error(self) -> None:
        fn = _tool_fn("create_scheduled_search")
        out = json.loads(await fn(
            instance="acme", name="n", query="*", time_range="-15m",
            cron_expression="0 */15 * * * ? *", notification_type="webhook",
        ))
        assert out["status"] == "error"
        assert "webhook_id is required" in out["message"]


class TestUpdateScheduledSearchFolderFailClosed:
    async def test_unresolvable_parent_folder_refuses_import(self) -> None:
        fn = _tool_fn("update_scheduled_search")
        definition = {
            "type": "SavedSearchWithScheduleSyncDefinition", "name": "Alert",
            "search": {"queryText": "*"},
            "searchSchedule": {"cronExpression": "0 0 * * * ? *"},
        }

        async def fake_request_json(instance, method, path, **kw):
            if "/export/" in path and path.endswith("/status"):
                return {"status": "Success"}
            if "/export/" in path and path.endswith("/result"):
                return definition
            if path.endswith("/path"):
                raise RuntimeError("HTTP 403 on GET /v2/content/X/path: forbidden")
            raise AssertionError(f"unexpected GET {path}")

        with (
            patch("sumologic_mcp.tools.scheduled_searches.request_json", side_effect=fake_request_json),
            patch("sumologic_mcp.tools.scheduled_searches.request", new_callable=AsyncMock) as req,
        ):
            req.return_value = _resp(200, {"id": "job1"})  # export job start
            out = json.loads(await fn(
                instance="acme", content_id="00000000064A078A", cron_expression="0 30 * * * ? *",
            ))

        assert out["status"] == "error"
        assert "refusing to import" in out["message"]
        assert "Nothing was changed" in out["message"]
        assert "HTTP 403" in out["message"]
        # Only the export POST happened — no import, no personal-folder fallback.
        assert all("/import" not in str(c.args) for c in req.await_args_list)


class TestErrorBodiesSurvive:
    async def test_update_insight_status_error_keeps_api_body(self) -> None:
        fn = _tool_fn("update_insight_status")
        body_text = '{"errors":[{"message":"Insight is already closed; reopen it first"}]}'
        insight = _resp(200, {"data": {"readableId": "INSIGHT-1", "name": "Suspicious"}})
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock, return_value=insight),
            patch("sumologic_mcp.tools.cse_insights.request", new_callable=AsyncMock) as req,
        ):
            req.return_value = _resp(400, text=body_text)
            out = json.loads(await fn(
                instance="acme", insight_id="INSIGHT-1", status="closed", resolution="No Action",
            ))
        envelope = out["data"]["action_result"]
        assert envelope["failed"] == 1
        assert "already closed" in envelope["errors"]["acme"]


class TestSecretHandling:
    async def test_installation_token_listing_strips_credential(self) -> None:
        fn = _tool_fn("list_installation_tokens")
        with (
            patch("sumologic_mcp.tools.tokens.request_json", new_callable=AsyncMock) as rj,
            patch("sumologic_mcp.tools.tokens.store_and_profile") as sap,
        ):
            rj.return_value = {"data": [
                {"id": "t1", "name": "prod", "status": "Active", "encodedTokenAndUrl": "SECRET"},
            ]}
            sap.return_value = "{}"
            await fn(instance="acme")
        stored = sap.call_args.args[0]
        assert stored == [{"id": "t1", "name": "prod", "status": "Active"}]

    async def test_check_approval_status_serves_minted_key_once(self) -> None:
        from sumologic_mcp.approval import pending_approvals

        fn = _tool_fn("check_approval_status")
        cid = "test-cid-secret-once"
        pending_approvals[cid] = {
            "tool_name": "create_service_account_access_key",
            "created_at": 10**12,
            "approval_result": {"decision": "approve", "approved": True, "correlation_id": cid},
            "action_result": {
                "status": "success", "message": "minted",
                "access_key": {"id": "suABC", "key": "s3cr3t", "label": "x"},
            },
            "error": None,
        }
        try:
            first = json.loads(await fn(correlation_id=cid))
            second = json.loads(await fn(correlation_id=cid))
        finally:
            pending_approvals.pop(cid, None)
        assert first["data"]["action_result"]["access_key"]["key"] == "s3cr3t"
        assert second["data"]["action_result"]["access_key"]["key"].startswith("[REDACTED")


class TestSmallSilentNoOps:
    async def test_query_signals_accepts_json_array_ruleid(self) -> None:
        fn = _tool_fn("query_signals")
        with patch("sumologic_mcp.tools.cse_search._run", new_callable=AsyncMock) as run:
            run.return_value = "{}"
            await fn(instance="acme", ruleid='["MATCH-S00150"]')
        query = run.await_args.args[1]
        assert 'ruleid="MATCH-S00150"' in query
        assert "[" not in query.split("|")[0]

    async def test_query_records_rejects_non_boolean_success(self) -> None:
        fn = _tool_fn("query_records")
        with patch("sumologic_mcp.tools.cse_search._run", new_callable=AsyncMock) as run:
            out = json.loads(await fn(instance="acme", success="yes"))
        assert out["status"] == "error" and "success must be" in out["message"]
        run.assert_not_awaited()

    async def test_bulk_delete_match_list_items_rejects_empty_ids(self) -> None:
        fn = _tool_fn("bulk_delete_match_list_items")
        out = json.loads(await fn(instance="acme", item_ids="[]"))
        assert out["status"] == "error" and "nothing to delete" in out["message"]

    async def test_cancel_search_unknown_id_message_has_no_stray_quotes(self) -> None:
        fn = _tool_fn("cancel_search")
        out = json.loads(await fn(search_id="sj_doesnotexist"))
        assert out["status"] == "error"
        assert out["message"].startswith("Unknown search_id")

    def test_cache_equality_matches_array_membership(self) -> None:
        from sumologic_mcp.cache import ResponseCache
        c = ResponseCache()
        with patch.object(ResponseCache, "_write_mirror", staticmethod(lambda *_: (None, "off"))):
            cid = c.store([{"id": 1, "tags": ["a", "b"]}, {"id": 2, "tags": ["c"]}], "t")
        out = c.query(cid, filter_dict={"tags": "b"})
        assert [i["id"] for i in out["items"]] == [1]

    def test_instance_repr_hides_access_key(self) -> None:
        from sumologic_mcp.config import Instance
        inst = Instance("n", "id", "SUPERSECRET", "us1", "https://x", "child")
        assert "SUPERSECRET" not in repr(inst)


class TestDeleteServiceAccountToctou:
    async def test_drifted_identity_is_not_executed(self) -> None:
        fn = _tool_fn("delete_service_account")
        card = {"name": "svc-old", "email": "svc@x"}
        with (
            patch("sumologic_mcp.tools.service_accounts.request_json", new_callable=AsyncMock, return_value=card),
            patch("sumologic_mcp.tools.service_accounts.request", new_callable=AsyncMock) as sr,
            patch("sumologic_mcp.tools.service_accounts.submit_for_approval", new_callable=AsyncMock) as sfa,
        ):
            sr.return_value = _resp(200, {"name": "svc-NEW", "email": "svc@x"})
            sfa.return_value = "{}"
            await fn(instance="acme", service_account_id="000000000000ABCD")
            result = await sfa.await_args.kwargs["execute"]()
        assert result["status"] == "error" and "NOT executed" in result["message"]
        assert all(c.args[1] != "DELETE" for c in sr.await_args_list)

    async def test_vanished_account_is_noop(self) -> None:
        fn = _tool_fn("delete_service_account")
        with (
            patch("sumologic_mcp.tools.service_accounts.request_json", new_callable=AsyncMock,
                  return_value={"name": "svc", "email": "e"}),
            patch("sumologic_mcp.tools.service_accounts.request", new_callable=AsyncMock) as sr,
            patch("sumologic_mcp.tools.service_accounts.submit_for_approval", new_callable=AsyncMock) as sfa,
        ):
            sr.return_value = _resp(404)
            sfa.return_value = "{}"
            await fn(instance="acme", service_account_id="000000000000ABCD")
            result = await sfa.await_args.kwargs["execute"]()
        assert result["status"] == "success" and "nothing deleted" in result["message"]



class TestCollectorFanoutByName:
    """Collector IDs are per-instance: a fan-out must be driven by
    collector_name, and the caller must be told in phase one (before
    confirming), not after (2026-09-03 external review)."""

    async def test_fanout_with_bare_collector_id_is_refused_before_confirmation(self, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.enforce())  # arm the confirm gate
        fn = _tool_fn("create_http_source")
        out = json.loads(await fn(
            instances="a,b", collector_id=5, name="src", source_category="/c",
        ))
        assert out["status"] == "error"                 # not confirmation_required
        assert "collector_name" in out["message"]

    async def test_fanout_with_bare_collector_id_is_refused_at_fanout_too(self) -> None:
        fn = _tool_fn("upgrade_collector")              # auto mode: gate skipped
        out = json.loads(await fn(instances="a,b", collector_id=5))
        assert out["status"] == "error"
        assert "collector_name" in out["message"]

    async def test_collector_name_resolves_per_instance(self) -> None:
        fn = _tool_fn("create_http_source")
        created = _resp(200, {"source": {"id": 7, "url": "https://ep"}})
        with (
            patch("sumologic_mcp.tools.collectors.request_json", new_callable=AsyncMock) as rj,
            patch("sumologic_mcp.tools.collectors.request", new_callable=AsyncMock, return_value=created) as req,
        ):
            rj.return_value = {"collector": {"id": 4242, "name": "Hosted-Prod"}}
            out = json.loads(await fn(
                instance="acme", collector_name="Hosted-Prod", name="src", source_category="/c",
            ))
        assert rj.await_args.args[2].startswith("/v1/collectors/name/Hosted-Prod")
        assert req.await_args.args[2] == "/v1/collectors/4242/sources"
        assert "Hosted-Prod" in out["message"] and "4242" in out["message"]

    async def test_neither_id_nor_name_is_an_error(self) -> None:
        fn = _tool_fn("create_http_source")
        out = json.loads(await fn(instance="acme", name="src", source_category="/c"))
        assert out["status"] == "error" and "collector_name" in out["message"]

    async def test_id_and_name_disagreeing_is_an_error(self) -> None:
        fn = _tool_fn("create_http_source")
        with patch("sumologic_mcp.tools.collectors.request_json", new_callable=AsyncMock) as rj:
            rj.return_value = {"collector": {"id": 4242, "name": "Hosted-Prod"}}
            out = json.loads(await fn(
                instance="acme", collector_id=1, collector_name="Hosted-Prod",
                name="src", source_category="/c",
            ))
        assert out["status"] == "error" and "pass one or the other" in out["message"]


class TestUpdateLogMappingCard:
    async def test_card_carries_full_replacement_body(self) -> None:
        fn = _tool_fn("update_log_mapping")
        ident = MagicMock(status_code=200)
        ident.json.return_value = {"data": {"name": "Okta auth", "source": "user"}}
        with (
            patch("sumologic_mcp.multi.request", new_callable=AsyncMock, return_value=ident),
            patch("sumologic_mcp.tools.cse_log_mappings.multi_instance_write", new_callable=AsyncMock) as miw,
        ):
            miw.return_value = "{}"
            await fn(
                instance="acme", log_mapping_id="abc", name="Okta auth v2",
                record_type="Authentication", product_guid="g", vendor="Okta",
                product="SSO", event_id_pattern="user.session.*",
            )
        params = miw.await_args.kwargs["parameters"]
        assert params["mapping_labels"] == {"acme": "Okta auth [user]"}
        assert params["changes"]["recordType"] == "Authentication"
        assert params["changes"]["structuredInputs"][0]["eventIdPattern"] == "user.session.*"
        assert params["enabled"] is None


# ── Round 3 (external review): soft-tier fan-outs addressed by a per-instance ID ──

from contextlib import contextmanager


@contextmanager
def _fake_instances(*names: str):
    from sumologic_mcp.config import Instance, registry
    for n in names:
        registry.add(Instance(n, f"id-{n}", "k", "us1", "https://api.example/api", "child"))
    try:
        yield
    finally:
        for n in names:
            registry.remove(n)


def _label_responder(labels: dict[str, str | None]):
    """multi.request fake: GET on target → 200 with that target's label, or 404."""
    async def _request(target, method, path, **kw):
        label = labels[target]
        if label is None:
            return _resp(404)
        return _resp(200, {"data": {"name": label}, "name": label, "title": label, "path": label})
    return _request


class TestIdentityGuardMechanism:
    async def test_enforce_returns_preview_when_labels_agree(self) -> None:
        from sumologic_mcp.multi import enforce_identity_guards
        from sumologic_mcp.util import identity_guard, label_cse_name

        @identity_guard("expression_id", "/sec/v1/rule-tuning-expressions/{expression_id}", label_cse_name)
        async def tool(instance: str, expression_id: str) -> str: return ""

        with patch("sumologic_mcp.multi.request", side_effect=_label_responder({"a": "TE X", "b": "TE X"})):
            preview = await enforce_identity_guards(tool, {"expression_id": "TUNING-EXPRESSION-21"}, ["a", "b"])
        assert preview == {"expression_id": {"a": "TE X", "b": "TE X"}}

    async def test_enforce_refuses_differing_labels(self) -> None:
        from sumologic_mcp.multi import enforce_identity_guards
        from sumologic_mcp.util import identity_guard, label_cse_name

        @identity_guard("expression_id", "/sec/v1/rule-tuning-expressions/{expression_id}", label_cse_name)
        async def tool(instance: str, expression_id: str) -> str: return ""

        with patch("sumologic_mcp.multi.request", side_effect=_label_responder({"a": "TE X", "b": "TE Y"})):
            with pytest.raises(ValueError, match="DIFFERENT objects.*TE X.*TE Y"):
                await enforce_identity_guards(tool, {"expression_id": "TUNING-EXPRESSION-21"}, ["a", "b"])

    async def test_enforce_refuses_when_missing_on_a_target(self) -> None:
        from sumologic_mcp.multi import enforce_identity_guards
        from sumologic_mcp.util import identity_guard, label_cse_name

        @identity_guard("expression_id", "/sec/v1/rule-tuning-expressions/{expression_id}", label_cse_name)
        async def tool(instance: str, expression_id: str) -> str: return ""

        with patch("sumologic_mcp.multi.request", side_effect=_label_responder({"a": "TE X", "b": None})):
            with pytest.raises(ValueError, match="'b': expression_id=TUNING-EXPRESSION-21 not found"):
                await enforce_identity_guards(tool, {"expression_id": "TUNING-EXPRESSION-21"}, ["a", "b"])

    async def test_skip_values_and_empty_are_not_checked(self) -> None:
        from sumologic_mcp.multi import enforce_identity_guards
        from sumologic_mcp.util import identity_guard, label_content_path

        @identity_guard("folder_id", "/v2/content/{folder_id}/path", label_content_path, skip_values=("personal",))
        async def tool(instance: str, folder_id: str = "personal") -> str: return ""

        with patch("sumologic_mcp.multi.request", new_callable=AsyncMock) as req:
            assert await enforce_identity_guards(tool, {"folder_id": "personal"}, ["a"]) == {}
            assert await enforce_identity_guards(tool, {"folder_id": ""}, ["a"]) == {}
        req.assert_not_awaited()

    async def test_many_guard_resolves_every_id_on_every_target(self) -> None:
        from sumologic_mcp.multi import enforce_identity_guards
        from sumologic_mcp.util import identity_guard, label_cse_name

        @identity_guard(
            "rule_ids", "/sec/v1/rules/{rule_ids}", label_cse_name, many=True,
        )
        async def tool(instance: str, rule_ids: str) -> str: return ""

        async def responder(target, method, path, **kwargs):
            rule_id = path.rsplit("/", 1)[-1]
            return _resp(200, {"data": {"name": f"Rule {rule_id}"}})

        with patch("sumologic_mcp.multi.request", side_effect=responder) as req:
            preview = await enforce_identity_guards(
                tool, {"rule_ids": '["MATCH-1", "THRESHOLD-2"]'}, ["a", "b"],
            )
        assert preview == {
            "rule_ids": {
                "MATCH-1": {"a": "Rule MATCH-1", "b": "Rule MATCH-1"},
                "THRESHOLD-2": {
                    "a": "Rule THRESHOLD-2", "b": "Rule THRESHOLD-2",
                },
            },
        }
        assert req.await_count == 4

    def test_every_soft_tier_id_fanout_tool_is_guarded(self) -> None:
        """Every ID parameter is individually guarded or forbidden."""
        import inspect
        from sumologic_mcp.server import mcp

        unguarded = []
        for name, tool in sorted(mcp._tool_manager._tools.items()):
            fn = tool.fn
            params = list(inspect.signature(fn).parameters)
            if "instances" not in params or not getattr(fn, "_is_write", False):
                continue
            if not getattr(fn, "_confirm_with_user", False):
                continue
            id_params = [
                p for p in params if p.endswith("_id") or p.endswith("_ids")
            ]
            if not id_params:
                continue
            guarded = {
                guard.param for guard in getattr(fn, "_identity_guards", ())
            }
            forbidden = set(getattr(fn, "_fanout_forbids", ()))
            uncovered = [
                param for param in id_params
                if param not in guarded and param not in forbidden
            ]
            if uncovered:
                unguarded.append(f"  {name}: {uncovered}")
        assert not unguarded, (
            "Soft-tier fan-out ID parameters with no @identity_guard or "
            "explicit fan-out prohibition:\n" + "\n".join(unguarded)
        )


class TestIdentityGuardEndToEnd:
    async def test_fanout_refused_at_execution_when_ids_diverge(self) -> None:
        fn = _tool_fn("add_insight_comment")   # bypass ON: confirm gate skipped, multi wrapper enforces
        with (
            _fake_instances("a", "b"),
            patch("sumologic_mcp.multi.request", side_effect=_label_responder({"a": "Brute force", "b": "Impossible travel"})),
            patch("sumologic_mcp.tools.cse_insights.request", new_callable=AsyncMock) as post,
        ):
            out = json.loads(await fn(instances="a,b", insight_id="INSIGHT-1", comment="hi"))
        assert out["status"] == "error"
        assert "DIFFERENT objects" in out["message"] and "Impossible travel" in out["message"]
        post.assert_not_awaited()

    async def test_fanout_proceeds_when_ids_agree(self) -> None:
        fn = _tool_fn("add_insight_comment")
        posted = _resp(200, {"data": {"id": "c1"}})
        with (
            _fake_instances("a", "b"),
            patch("sumologic_mcp.multi.request", side_effect=_label_responder({"a": "Brute force", "b": "Brute force"})),
            patch("sumologic_mcp.tools.cse_insights.request", new_callable=AsyncMock, return_value=posted) as post,
        ):
            out = json.loads(await fn(instances="a,b", insight_id="INSIGHT-1", comment="hi"))
        assert out["succeeded"] == 2
        assert post.await_count == 2

    async def test_phase_one_refuses_before_confirmation_and_previews_labels(self, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.enforce())
        fn = _tool_fn("update_dashboard")
        with (
            _fake_instances("a", "b"),
            patch("sumologic_mcp.multi.request", side_effect=_label_responder({"a": "SOC Overview", "b": "Billing"})),
        ):
            refused = json.loads(await fn(instances="a,b", dashboard_id="dash1", updates="{}"))
        assert refused["status"] == "error" and "DIFFERENT objects" in refused["message"]

        with (
            _fake_instances("a", "b"),
            patch("sumologic_mcp.multi.request", side_effect=_label_responder({"a": "SOC Overview", "b": "SOC Overview"})),
        ):
            asked = json.loads(await fn(instances="a,b", dashboard_id="dash1", updates="{}"))
        assert asked["status"] == "confirmation_required"
        assert asked["data"]["identity_preview"] == {"dashboard_id": {"a": "SOC Overview", "b": "SOC Overview"}}

    async def test_identity_change_after_card_invalidates_token(self, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.enforce())
        fn = _tool_fn("update_dashboard")
        calls = 0

        async def changed_between_calls(target, method, path, **kwargs):
            nonlocal calls
            label = "SOC Overview" if calls < 2 else "Replacement"
            calls += 1
            return _resp(200, {"title": label})

        with (
            _fake_instances("a", "b"),
            patch("sumologic_mcp.multi.request", side_effect=changed_between_calls),
            patch("sumologic_mcp.tools.dashboards.request_json", new_callable=AsyncMock) as write,
        ):
            first = json.loads(await fn(
                instances="a,b", dashboard_id="dash1", updates="{}",
            ))
            second = json.loads(await fn(
                instances="a,b", dashboard_id="dash1", updates="{}",
                confirm_token=first["data"]["confirm_token"],
            ))
        assert second["status"] == "error"
        assert "different call" in second["message"]
        write.assert_not_awaited()

    async def test_identity_change_during_execution_is_refused(self, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.enforce())
        fn = _tool_fn("update_dashboard")
        calls = 0

        async def changed_after_confirmation(target, method, path, **kwargs):
            nonlocal calls
            label = "SOC Overview" if calls < 4 else "Replacement"
            calls += 1
            return _resp(200, {"title": label})

        with (
            _fake_instances("a", "b"),
            patch("sumologic_mcp.multi.request", side_effect=changed_after_confirmation),
            patch("sumologic_mcp.tools.dashboards.request_json", new_callable=AsyncMock) as write,
        ):
            first = json.loads(await fn(
                instances="a,b", dashboard_id="dash1", updates="{}",
            ))
            second = json.loads(await fn(
                instances="a,b", dashboard_id="dash1", updates="{}",
                confirm_token=first["data"]["confirm_token"],
            ))
        assert second["status"] == "error"
        assert "identity changed after confirmation" in second["message"]
        write.assert_not_awaited()


class TestCollectorFanoutForbidsId:
    async def test_name_plus_id_fanout_is_refused_before_confirmation(self, monkeypatch) -> None:
        monkeypatch.setattr("sumologic_mcp.approval.mode", ApprovalMode.enforce())
        fn = _tool_fn("create_http_source")
        out = json.loads(await fn(
            instances="a,b", collector_name="Hosted", collector_id=5, name="s", source_category="/c",
        ))
        assert out["status"] == "error" and "must not be given ['collector_id']" in out["message"]

    async def test_name_plus_id_fanout_is_refused_at_execution(self) -> None:
        fn = _tool_fn("upgrade_collector")
        out = json.loads(await fn(instances="a,b", collector_name="Hosted", collector_id=5))
        assert out["status"] == "error" and "partial execution" in out["message"]


class TestExactCapIsNotTruncation:
    async def test_paginate_token_exact_cap_with_null_next_is_complete(self) -> None:
        from sumologic_mcp.client import paginate_token
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj:
            rj.return_value = {"data": [{"id": 1}, {"id": 2}], "next": None}
            result = await paginate_token("i", "/v1/x", items_key="data", max_items=2, page_size=50)
        assert len(result.items) == 2 and result.truncated is False

    async def test_paginate_token_exact_cap_with_live_next_is_truncated(self) -> None:
        from sumologic_mcp.client import paginate_token
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj:
            rj.return_value = {"data": [{"id": 1}, {"id": 2}], "next": "more"}
            result = await paginate_token("i", "/v1/x", items_key="data", max_items=2, page_size=50)
        assert result.truncated is True

    async def test_paginate_offset_exact_cap_short_page_is_complete(self) -> None:
        from sumologic_mcp.client import paginate_offset
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj:
            rj.return_value = {"items": [{"id": 1}, {"id": 2}]}
            result = await paginate_offset("i", "GET", "/v1/x", items_key="items", page_size=50, max_items=2)
        assert len(result.items) == 2 and result.truncated is False

    async def test_paginate_offset_exact_cap_full_page_is_truncated(self) -> None:
        from sumologic_mcp.client import paginate_offset
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj:
            rj.return_value = {"items": [{"id": 1}, {"id": 2}]}
            result = await paginate_offset("i", "GET", "/v1/x", items_key="items", page_size=2, max_items=2)
        assert result.truncated is True
