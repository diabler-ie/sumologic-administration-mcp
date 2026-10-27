"""Tests for the CSE query linter (query_lint.py).

Each check encodes a shape verified live to silently zero a CSE-index
scan (docs/decisions.md). The linter must catch the bad shape AND stay
quiet on the corrected form — a noisy linter would train callers to
ignore it.
"""

from __future__ import annotations

import json

from sumologic_mcp.query_lint import format_lint_warning, lint_query


class TestScope:
    def test_non_cse_query_not_linted(self) -> None:
        assert lint_query('_sourceCategory=prod lower(x) | where a = "true"') == []

    def test_cse_scope_in_pipe_only_not_linted(self) -> None:
        # The CSE marker must be in the scope line, not e.g. a string later.
        assert lint_query("error | count") == []


class TestBadFunctions:
    def test_lower_flagged(self) -> None:
        q = '_index=sec_signal | where lower(entities) contains "bob" | count'
        findings = lint_query(q)
        assert any("toLowerCase" in f for f in findings)

    def test_upper_flagged(self) -> None:
        q = "_index=sec_record_audit | where upper(action) = X | count"
        assert any("toUpperCase" in f for f in lint_query(q))

    def test_tolowercase_not_flagged(self) -> None:
        q = '_index=sec_signal | where toLowerCase(entities) contains "bob" | count'
        assert lint_query(q) == []


class TestQuotedBooleans:
    def test_quoted_boolean_flagged(self) -> None:
        q = '_index=sec_record_authentication | where success = "true" | count'
        assert any("unquoted" in f for f in lint_query(q))

    def test_unquoted_boolean_not_flagged(self) -> None:
        q = "_index=sec_record_authentication | where success = true | count"
        assert lint_query(q) == []

    def test_bare_boolean_not_flagged(self) -> None:
        q = "_index=sec_record_authentication | where success | count"
        assert lint_query(q) == []


class TestArrayFieldEquality:
    def test_suppressedreasons_empty_array_literal_flagged(self) -> None:
        q = '_index=sec_signal | where suppressedreasons = "[]" | count'
        assert any("isEmpty(suppressedreasons)" in f for f in lint_query(q))

    def test_suppressedreasons_empty_string_flagged(self) -> None:
        q = '_index=sec_signal | where suppressedreasons = "" | count'
        assert any("isEmpty(suppressedreasons)" in f for f in lint_query(q))

    def test_tags_empty_array_flagged(self) -> None:
        q = '_index=sec_signal | where tags != "[]" | count'
        assert any("isEmpty(tags)" in f for f in lint_query(q))

    def test_isempty_form_not_flagged(self) -> None:
        q = "_index=sec_signal | where isEmpty(suppressedreasons) | count"
        assert lint_query(q) == []


class TestCountByListApiFields:
    def test_count_by_suppressed_flagged(self) -> None:
        q = "_index=sec_signal | count by ruleid, suppressed"
        assert any("list-API object field" in f for f in lint_query(q))

    def test_count_by_suppressed_with_derivation_not_flagged(self) -> None:
        q = (
            '_index=sec_signal | if(isEmpty(suppressedreasons), "false", "true") '
            "as suppressed | count by ruleid, suppressed"
        )
        assert lint_query(q) == []

    def test_count_by_entity_flagged(self) -> None:
        q = "_index=sec_signal | count by entity"
        assert any("no top-level `entity` field" in f for f in lint_query(q))

    def test_count_by_entity_value_not_flagged(self) -> None:
        q = (
            '_index=sec_signal | json field=entities "[0].value" as entity_value '
            "| count by entity_value"
        )
        assert lint_query(q) == []


class TestCamelCaseScopeFields:
    def test_camelcase_scope_field_flagged(self) -> None:
        q = '_index=sec_signal ruleId="MATCH-S00150" | count'
        findings = lint_query(q)
        assert any("'ruleid'" in f for f in findings)

    def test_lowercase_scope_field_not_flagged(self) -> None:
        q = '_index=sec_signal ruleid="MATCH-S00150" | count'
        assert lint_query(q) == []

    def test_uppercase_in_quoted_value_not_flagged(self) -> None:
        # The rule ID value contains uppercase — must not trip the check.
        q = '_index=sec_record_audit metadata_deviceeventid="Security-4697" | count'
        assert lint_query(q) == []

    def test_metadata_camelcase_flagged(self) -> None:
        q = '_index=sec_record_audit metadata_deviceEventId="Security-4697" | count'
        assert any("metadata_deviceeventid" in f for f in lint_query(q))

    def test_camelcase_after_pipe_not_flagged(self) -> None:
        # Post-pipe fields can be derived aliases with any casing.
        q = (
            '_index=sec_signal | json field=fullrecords "[0].http_userAgent" '
            "as userAgent | where userAgent = X | count by userAgent"
        )
        assert lint_query(q) == []


class TestQuotedGlobEquality:
    def test_scope_quoted_glob_flagged(self) -> None:
        # Verified live 2026-07-16: name="Palo Alto*" → 0 results over a
        # full scan, while the matches form returned 62k.
        q = '_index=sec_signal name="Palo Alto*" | count'
        findings = lint_query(q)
        assert any("literal asterisk" in f for f in findings)
        assert any("'name'" in f for f in findings)

    def test_where_quoted_glob_flagged(self) -> None:
        q = '_index=sec_signal | where name = "Palo Alto*" | count'
        assert any("literal asterisk" in f for f in lint_query(q))

    def test_single_quoted_glob_flagged(self) -> None:
        q = "_index=sec_record_authentication user_username='*Irvin*' | count"
        assert any("literal asterisk" in f for f in lint_query(q))

    def test_unquoted_glob_not_flagged(self) -> None:
        # Unquoted scope globs work (and are case-insensitive).
        q = "_index=sec_record_authentication user_username=*logicmon* | count"
        assert lint_query(q) == []

    def test_matches_glob_not_flagged(self) -> None:
        # matches is the glob operator — quotes are fine there.
        q = '_index=sec_signal | where name matches "Palo Alto*" | count'
        assert lint_query(q) == []

    def test_quoted_literal_without_glob_not_flagged(self) -> None:
        q = '_index=sec_signal name="Allowed Inbound RDP Traffic" | count'
        assert lint_query(q) == []

    def test_index_wildcard_not_flagged(self) -> None:
        # _index=sec_record_* is unquoted — works, must stay quiet.
        q = "_index=sec_record_* | count"
        assert lint_query(q) == []

    def test_parse_template_not_flagged(self) -> None:
        # parse templates put the * inside the quoted string but not
        # directly after an =quote boundary.
        q = '_index=sec_record_audit | parse field=commandline "user=* " as u | count by u'
        assert lint_query(q) == []


class TestBareStarIndex:
    # These two checks are universal — they must fire on non-CSE queries
    # too (the live repro was on the default index + a raw partition).

    def test_bare_star_flagged_on_non_cse_query(self) -> None:
        # Verified live 2026-07-23: this exact shape → 0 results / 0 bytes
        # / 2.08s; identical query minus `_index=*` → 29,264 msgs / 10.8GB.
        q = '_index=* _collector="ORION" | count'
        findings = lint_query(q)
        assert any("matches NO indexes" in f for f in findings)

    def test_bare_star_with_spaces_flagged(self) -> None:
        q = "_index = * error | count"
        assert any("matches NO indexes" in f for f in lint_query(q))

    def test_prefix_wildcard_not_flagged(self) -> None:
        # Verified live same day: scanned 15.3GB, correct groups.
        q = "_index=sec_record* device_hostname=*orion* | count by _view, device_hostname"
        assert lint_query(q) == []

    def test_named_index_not_flagged(self) -> None:
        q = '_index=sumologic_default _collector="ORION" | count'
        assert lint_query(q) == []

    def test_star_in_quoted_value_not_flagged(self) -> None:
        q = '_sourceCategory=prod "_index=*" | count'
        assert lint_query(q) == []


class TestGroupByIndex:
    def test_count_by_index_flagged_on_cse_query(self) -> None:
        # Verified live 2026-07-23: `| count` → 870 (13.7MB scanned);
        # `| count by _index` on the same scope → 0 results / 0 bytes.
        q = '_index=sec_signal "orion" | count by _index'
        findings = lint_query(q)
        assert any("group by `_view` instead" in f for f in findings)

    def test_count_by_index_flagged_on_non_cse_query(self) -> None:
        q = "_sourceCategory=prod/* | count by _index, _collector"
        assert any("group by `_view` instead" in f for f in lint_query(q))

    def test_count_by_view_not_flagged(self) -> None:
        q = '_index=sec_signal "orion" | count by _view'
        assert lint_query(q) == []

    def test_sum_by_index_flagged(self) -> None:
        q = "_index=sumologic_default | sum(bytes) by _index"
        assert any("group by `_view` instead" in f for f in lint_query(q))

    def test_count_with_alias_by_index_flagged(self) -> None:
        q = "_sourceCategory=prod | count as sessions by _index"
        assert any("group by `_view` instead" in f for f in lint_query(q))

    def test_sort_by_index_not_flagged(self) -> None:
        # Only aggregating by _index is verified to zero the scan; a
        # trailing sort must not trip the check.
        q = "_sourceCategory=prod | count by _view | sort by _count"
        assert lint_query(q) == []

    def test_similar_field_name_not_flagged(self) -> None:
        q = "_sourceCategory=prod | count by _index_name"
        assert lint_query(q) == []


class TestFormatting:
    def test_format_joins_findings(self) -> None:
        out = format_lint_warning(["a", "b"])
        assert out.startswith("query lint: ")
        assert "a" in out and "b" in out


class TestToolIntegration:
    async def test_query_signals_rejects_bare_entity_type(self) -> None:
        from sumologic_mcp.server import mcp

        # Validation fires before any instance resolution or network call.
        result = await mcp.call_tool(
            "query_signals",
            {"instance": "nonexistent", "entity_type": "username"},
        )
        data = json.loads(result[1]["result"])
        assert data["status"] == "error"
        assert "_username" in data["message"]

    def test_severity_checker(self) -> None:
        from sumologic_mcp.tools.cse_insights import _severity_error

        assert _severity_error("HIGH") is None
        assert _severity_error("critical") is None
        assert _severity_error(" low ") is None
        err = _severity_error("URGENT")
        assert err is not None and "LOW, MEDIUM, HIGH, CRITICAL" in err

    async def test_start_search_attaches_lint_warning(self, monkeypatch) -> None:
        # start_search returns before any results exist, so the lint
        # warning in its response is the only pre-collection signal that
        # the query will silently zero.
        from types import SimpleNamespace

        from sumologic_mcp.server import mcp
        from sumologic_mcp.tools import async_search as mod

        handle = SimpleNamespace(search_id="bgs-test", overall="running")
        monkeypatch.setattr(mod.registry, "get", lambda name: object())
        monkeypatch.setattr(mod.manager, "start", lambda *a, **k: handle)
        monkeypatch.setattr(mod.manager, "status_path", lambda sid: f"/tmp/{sid}.json")
        monkeypatch.setattr(mod.manager, "watch_command", lambda sid: "watch")

        result = await mcp.call_tool(
            "start_search",
            {"query": '_index=* _collector="X" | count', "instance": "fake"},
        )
        data = json.loads(result[1]["result"])
        assert data["status"] == "success"
        assert "matches NO indexes" in data["data"]["warning"]

        result = await mcp.call_tool(
            "start_search",
            {"query": '_index=sumologic_default "X" | count', "instance": "fake"},
        )
        data = json.loads(result[1]["result"])
        assert "warning" not in data["data"]
