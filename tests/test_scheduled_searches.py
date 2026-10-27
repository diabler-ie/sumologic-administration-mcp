"""update_scheduled_search ``enabled`` toggle.

Sumo's content-sync API has no native "disabled schedule" state — the only
way to pause a scheduled search without losing the saved query is to drop
``searchSchedule`` from the SyncDefinition. These tests lock in that the
``enabled`` tri-state on update_scheduled_search does exactly that, and
guards the surrounding edge cases (incompatible knobs, re-enable on a
search that has no stashed schedule).
"""

from __future__ import annotations

import json
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch


def _tool_fn(name: str):
    from sumologic_mcp.server import mcp
    return mcp._tool_manager._tools[name].fn


def _resp(json_data: dict[str, Any]) -> MagicMock:
    """Build a fake httpx response that ensure_success() accepts."""
    r = MagicMock()
    r.status_code = 200
    r.json.return_value = json_data
    r.text = json.dumps(json_data)
    r.content = r.text.encode()
    return r


def _scheduled_definition() -> dict[str, Any]:
    """A minimal SavedSearchWithScheduleSyncDefinition shaped like Sumo's export."""
    return {
        "type": "SavedSearchWithScheduleSyncDefinition",
        "name": "Account Lockout - Entra ID",
        "description": "Test lockout alert",
        "search": {
            "queryText": "_sourceCategory=test | count",
            "defaultTimeRange": "-2h",
            "byReceiptTime": False,
            "viewName": "",
            "viewStartTime": None,
            "queryParameters": [],
        },
        "searchSchedule": {
            "cronExpression": "0 */15 * * * ? *",
            "displayableTimeRange": "-2h",
            "parseableTimeRange": {
                "type": "BeginBoundedTimeRange",
                "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": "-2h"},
                "to": None,
            },
            "timeZone": "UTC",
            "threshold": {"thresholdType": None, "operator": "gt", "count": 0},
            "notification": {
                "taskType": "EmailSearchNotificationSyncDefinition",
                "toList": ["alerts@example.com"],
                "subjectTemplate": "Search Results: {{SearchName}}",
                "includeQuery": True,
                "includeResultSet": True,
                "includeHistogram": False,
                "includeCsvAttachment": False,
            },
            "scheduleType": "Custom",
            "muteErrorEmails": False,
            "parameters": [],
        },
    }


def _make_route_fakes(definition: dict[str, Any]):
    """Build (request, request_json) side_effects that walk the
    update_scheduled_search call sequence with a captured import payload.

    ``captured["import_body"]`` ends up with the JSON the tool sent to
    the Content Library import endpoint — the thing the test cares about.
    """
    captured: dict[str, Any] = {"import_body": None, "deletes": []}

    async def fake_request_json(instance, method, path, **kwargs):
        if "/export/" in path and path.endswith("/status"):
            return {"status": "Success"}
        if "/export/" in path and path.endswith("/result"):
            return definition
        if path == "/v2/content/path":
            return {"id": "0000000000FOLDER1"}
        if path.endswith("/path") and "/content/" in path:
            return {"path": "/Library/Users/api/Account Lockout - Entra ID"}
        if path == "/v2/content/folders/personal":
            return {"id": "0000000000PERSONL"}
        if "/import/" in path and path.endswith("/status"):
            return {"status": "Success"}
        raise AssertionError(f"unexpected request_json: {method} {path} {kwargs}")

    async def fake_request(instance, method, path, **kwargs):
        if method == "POST" and path.endswith("/export"):
            return _resp({"id": "EXPORTJOB1"})
        if method == "POST" and "/folders/" in path and path.endswith("/import"):
            captured["import_body"] = kwargs.get("json")
            return _resp({"id": "IMPORTJOB1"})
        if method == "DELETE" and path.endswith("/delete"):
            captured["deletes"].append(path)
            return _resp({})
        raise AssertionError(f"unexpected request: {method} {path} {kwargs}")

    return captured, fake_request, fake_request_json


# ---------------------------------------------------------------------------
# enabled=False — happy path
# ---------------------------------------------------------------------------

async def test_disable_drops_search_schedule_from_import_payload() -> None:
    """enabled=False must remove searchSchedule from the re-import payload —
    that's the only mechanism Sumo's sync API offers for pausing a
    scheduled search without losing the saved query."""
    update = _tool_fn("update_scheduled_search")
    captured, fake_request, fake_request_json = _make_route_fakes(
        _scheduled_definition()
    )

    with patch(
        "sumologic_mcp.tools.scheduled_searches.request",
        new=AsyncMock(side_effect=fake_request),
    ):
        with patch(
            "sumologic_mcp.tools.scheduled_searches.request_json",
            new=AsyncMock(side_effect=fake_request_json),
        ):
            result = await update(
                instance="test",
                content_id="0000000006686340",
                enabled=False,
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success", parsed
    assert captured["import_body"] is not None, "import was not called"
    assert "searchSchedule" not in captured["import_body"], (
        "searchSchedule must be dropped when enabled=False; got: "
        f"{captured['import_body'].get('searchSchedule')!r}"
    )
    # Saved-search side of the payload must survive untouched.
    assert captured["import_body"]["search"]["queryText"] == (
        "_sourceCategory=test | count"
    )
    assert captured["import_body"]["type"] == "SavedSearchWithScheduleSyncDefinition"


async def test_disable_preserves_concurrent_search_field_updates() -> None:
    """A disable call can still update saved-search fields (name, query,
    description, time_range). Those writes apply to the search half of the
    payload even when the schedule is dropped."""
    update = _tool_fn("update_scheduled_search")
    captured, fake_request, fake_request_json = _make_route_fakes(
        _scheduled_definition()
    )

    with patch(
        "sumologic_mcp.tools.scheduled_searches.request",
        new=AsyncMock(side_effect=fake_request),
    ):
        with patch(
            "sumologic_mcp.tools.scheduled_searches.request_json",
            new=AsyncMock(side_effect=fake_request_json),
        ):
            result = await update(
                instance="test",
                content_id="0000000006686340",
                enabled=False,
                description="[DISABLED 2026-06-30 per ticket] original desc",
                time_range="-1h",
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success", parsed
    body = captured["import_body"]
    assert body is not None
    assert "searchSchedule" not in body
    assert body["description"].startswith("[DISABLED 2026-06-30")
    assert body["search"]["defaultTimeRange"] == "-1h"


# ---------------------------------------------------------------------------
# enabled=False — incompatible knobs
# ---------------------------------------------------------------------------

async def test_disable_rejects_schedule_only_knobs() -> None:
    """Pairing enabled=False with cron_expression / timezone / email_*
    would silently discard those writes when searchSchedule is popped.
    Fail fast instead, before any HTTP call."""
    update = _tool_fn("update_scheduled_search")

    incompatible = [
        {"cron_expression": "0 0 * * * ? *"},
        {"timezone": "America/Los_Angeles"},
        {"email_recipients": "other@example.com"},
        {"email_subject": "New subject"},
    ]

    for extra in incompatible:
        with patch(
            "sumologic_mcp.tools.scheduled_searches.request",
            new=AsyncMock(side_effect=AssertionError("should not call request")),
        ):
            with patch(
                "sumologic_mcp.tools.scheduled_searches.request_json",
                new=AsyncMock(side_effect=AssertionError("should not call request_json")),
            ):
                result = await update(
                    instance="test",
                    content_id="0000000006686340",
                    enabled=False,
                    **extra,
                )
        parsed = json.loads(result)
        assert parsed["status"] == "error", (extra, parsed)
        assert "enabled=False" in parsed["message"], parsed["message"]


# ---------------------------------------------------------------------------
# enabled=True — guard rails
# ---------------------------------------------------------------------------

async def test_enable_errors_when_search_has_no_stored_schedule() -> None:
    """The sync API cannot retroactively rehydrate a dropped schedule's
    cron + notification config. enabled=True on a search without a
    searchSchedule must error and direct the user to
    create_scheduled_search."""
    update = _tool_fn("update_scheduled_search")

    bare_definition = _scheduled_definition()
    bare_definition.pop("searchSchedule")

    _, fake_request, fake_request_json = _make_route_fakes(bare_definition)

    with patch(
        "sumologic_mcp.tools.scheduled_searches.request",
        new=AsyncMock(side_effect=fake_request),
    ):
        with patch(
            "sumologic_mcp.tools.scheduled_searches.request_json",
            new=AsyncMock(side_effect=fake_request_json),
        ):
            result = await update(
                instance="test",
                content_id="0000000006686340",
                enabled=True,
            )

    parsed = json.loads(result)
    assert parsed["status"] == "error", parsed
    assert "create_scheduled_search" in parsed["message"]


async def test_enable_is_noop_when_schedule_already_present() -> None:
    """enabled=True on an already-scheduled search re-imports with the
    schedule intact (no-op assertion). Other field updates still apply."""
    update = _tool_fn("update_scheduled_search")
    captured, fake_request, fake_request_json = _make_route_fakes(
        _scheduled_definition()
    )

    with patch(
        "sumologic_mcp.tools.scheduled_searches.request",
        new=AsyncMock(side_effect=fake_request),
    ):
        with patch(
            "sumologic_mcp.tools.scheduled_searches.request_json",
            new=AsyncMock(side_effect=fake_request_json),
        ):
            result = await update(
                instance="test",
                content_id="0000000006686340",
                enabled=True,
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success", parsed
    body = captured["import_body"]
    assert body is not None
    assert isinstance(body.get("searchSchedule"), dict)
    assert body["searchSchedule"]["cronExpression"] == "0 */15 * * * ? *"


# ---------------------------------------------------------------------------
# time_range — bounded relative form ("-FROM..-TO")
# ---------------------------------------------------------------------------

def test_build_time_range_fields_simple_relative() -> None:
    """Single ``-Nm`` form: from set, to=None, displayable mirrors from.
    This is the legacy behaviour and must not change for callers that
    don't use the bounded syntax."""
    from sumologic_mcp.tools.scheduled_searches import _build_time_range_fields

    default_tr, displayable_tr, parseable_tr = _build_time_range_fields("-16m")

    assert default_tr == "-16m"
    assert displayable_tr == "-16m"
    assert parseable_tr == {
        "type": "BeginBoundedTimeRange",
        "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": "-16m"},
        "to": None,
    }


def test_build_time_range_fields_bounded_relative() -> None:
    """``-FROM..-TO`` produces a parseableTimeRange with both bounds set.
    displayableTimeRange falls back to the ``from`` portion because
    Sumo's content-import API rejects ``-20m..-5m`` strings in that
    field (only single-relative parses there)."""
    from sumologic_mcp.tools.scheduled_searches import _build_time_range_fields

    default_tr, displayable_tr, parseable_tr = _build_time_range_fields("-20m..-5m")

    assert default_tr == "-20m"
    assert displayable_tr == "-20m"
    assert parseable_tr == {
        "type": "BeginBoundedTimeRange",
        "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": "-20m"},
        "to": {"type": "RelativeTimeRangeBoundary", "relativeTime": "-5m"},
    }


def test_build_time_range_fields_bounded_with_now() -> None:
    """``-20m..now`` is a synonym for ``-20m`` — the explicit ``now``
    upper bound collapses to ``to=None`` so the parseableTimeRange shape
    matches the simple-relative form (no downstream consumer has to
    special-case it)."""
    from sumologic_mcp.tools.scheduled_searches import _build_time_range_fields

    _, _, parseable_tr = _build_time_range_fields("-20m..now")

    assert parseable_tr["to"] is None


def test_build_time_range_fields_tolerates_whitespace() -> None:
    """Whitespace around the parts of the bounded form is stripped —
    users typing ``"-20m .. -5m"`` (with spaces) get the same result
    as the canonical form."""
    from sumologic_mcp.tools.scheduled_searches import _build_time_range_fields

    _, _, parseable_tr = _build_time_range_fields(" -20m .. -5m ")

    assert parseable_tr["from"]["relativeTime"] == "-20m"
    assert parseable_tr["to"]["relativeTime"] == "-5m"


async def test_update_bounded_time_range_lands_in_import_payload() -> None:
    """End-to-end: passing ``time_range="-20m..-5m"`` to
    update_scheduled_search must produce a re-import payload whose
    parseableTimeRange has both ``from`` and ``to`` set. This is the
    payload shape that actually changes the schedule's run window in
    Sumo — without it, the simple-relative ``-Nm`` form keeps
    ``to=null`` (anchored at now) and the bounded behaviour is lost."""
    update = _tool_fn("update_scheduled_search")
    captured, fake_request, fake_request_json = _make_route_fakes(
        _scheduled_definition()
    )

    with patch(
        "sumologic_mcp.tools.scheduled_searches.request",
        new=AsyncMock(side_effect=fake_request),
    ):
        with patch(
            "sumologic_mcp.tools.scheduled_searches.request_json",
            new=AsyncMock(side_effect=fake_request_json),
        ):
            result = await update(
                instance="test",
                content_id="0000000006686340",
                time_range="-20m..-5m",
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success", parsed
    body = captured["import_body"]
    assert body is not None
    parseable = body["searchSchedule"]["parseableTimeRange"]
    assert parseable["from"]["relativeTime"] == "-20m"
    assert parseable["to"] == {
        "type": "RelativeTimeRangeBoundary",
        "relativeTime": "-5m",
    }
    # displayableTimeRange must stay a single-relative form — the Sumo
    # import API rejects "-20m..-5m" there.
    assert body["searchSchedule"]["displayableTimeRange"] == "-20m"


# ---------------------------------------------------------------------------
# enabled=None (default) — backwards compatibility
# ---------------------------------------------------------------------------

async def test_default_enabled_none_preserves_existing_schedule() -> None:
    """Existing callers that omit enabled must see no change in behaviour."""
    update = _tool_fn("update_scheduled_search")
    captured, fake_request, fake_request_json = _make_route_fakes(
        _scheduled_definition()
    )

    with patch(
        "sumologic_mcp.tools.scheduled_searches.request",
        new=AsyncMock(side_effect=fake_request),
    ):
        with patch(
            "sumologic_mcp.tools.scheduled_searches.request_json",
            new=AsyncMock(side_effect=fake_request_json),
        ):
            result = await update(
                instance="test",
                content_id="0000000006686340",
                cron_expression="0 */30 * * * ? *",
            )

    parsed = json.loads(result)
    assert parsed["status"] == "success", parsed
    body = captured["import_body"]
    assert body is not None
    assert body["searchSchedule"]["cronExpression"] == "0 */30 * * * ? *"
    # everything else still there
    assert body["searchSchedule"]["notification"]["taskType"] == (
        "EmailSearchNotificationSyncDefinition"
    )


# --- Quartz cron + CSE-signal query pre-flight (api_gotchas § Scheduled searches) ---


def test_quartz_cron_unix_five_fields_rejected() -> None:
    from sumologic_mcp.tools.scheduled_searches import _quartz_cron_error
    msg = _quartz_cron_error("*/15 * * * *")
    assert msg is not None
    assert "unix 5-field" in msg
    assert "0 */15 * * * ? *" in msg


def test_quartz_cron_valid_forms_pass() -> None:
    from sumologic_mcp.tools.scheduled_searches import _quartz_cron_error
    for expr in ("0 */15 * * * ? *", "0 0 * * * ?", "0 0 8 ? * MON-FRI *", "0 30 6 1 * ? 2027"):
        assert _quartz_cron_error(expr) is None, expr


def test_quartz_cron_both_day_fields_set_rejected() -> None:
    from sumologic_mcp.tools.scheduled_searches import _quartz_cron_error
    msg = _quartz_cron_error("0 0 8 * * * *")
    assert msg is not None
    assert "'?'" in msg


def test_quartz_cron_both_day_fields_question_rejected() -> None:
    from sumologic_mcp.tools.scheduled_searches import _quartz_cron_error
    assert _quartz_cron_error("0 0 8 ? * ? *") is not None


def test_quartz_cron_wrong_field_count_rejected() -> None:
    from sumologic_mcp.tools.scheduled_searches import _quartz_cron_error
    assert "3 field" in (_quartz_cron_error("0 0 8") or "")


def test_cse_signal_query_complete_is_quiet() -> None:
    from sumologic_mcp.tools.scheduled_searches import _cse_signal_query_warnings
    q = ('_index=sec_record_authentication | count by user_username '
         '| 5 as normalizedseverity | "Initial Access" as stage')
    assert _cse_signal_query_warnings(q) == []


def test_cse_signal_query_missing_fields_warns_not_errors() -> None:
    from sumologic_mcp.tools.scheduled_searches import _cse_signal_query_warnings
    out = _cse_signal_query_warnings("_sourceCategory=foo | count by src_ip")
    assert len(out) == 1
    assert "normalizedseverity" in out[0]
    assert "stage" in out[0]
    assert "entity field" in out[0]
    assert "no signals" in out[0]


def test_cse_signal_query_stage_is_whole_word() -> None:
    from sumologic_mcp.tools.scheduled_searches import _cse_signal_query_warnings
    # "stages" / "backstage" must not satisfy the stage check
    out = _cse_signal_query_warnings(
        '"x" as backstage | 5 as normalizedseverity | user_username'
    )
    assert out and "stage (" in out[0]


async def test_create_rejects_unix_cron_before_any_request() -> None:
    fn = _tool_fn("create_scheduled_search")
    with patch("sumologic_mcp.tools.scheduled_searches.request", new=AsyncMock()) as req, \
         patch("sumologic_mcp.tools.scheduled_searches.request_json", new=AsyncMock()) as rj:
        out = json.loads(await fn(
            instance="acme", name="t", query="x", time_range="-15m",
            cron_expression="*/15 * * * *", notification_type="email",
            email_recipients="a@b.c",
        ))
    assert out["status"] == "error"
    assert "unix 5-field" in out["message"]
    req.assert_not_called()
    rj.assert_not_called()
