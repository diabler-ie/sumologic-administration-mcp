"""Unit tests for cse_search query builders.

These tests cover only the pure-function query construction — no live API calls.
Each test asserts on the produced query string so accidental changes to field
naming, JSON extraction, or operator placement get caught immediately.
"""

from __future__ import annotations

import pytest

from sumologic_mcp.tools.cse_search import (
    _LIMIT_MAX,
    _LIMIT_MIN,
    _clamp_limit,
    _quote,
    _scope_eq,
    _scope_eq_or_list,
    build_signals_query,
    build_records_query,
    build_failures_query,
    build_endpoint_query,
    build_pivot_query,
    validate_pivot_type,
)


class TestQuoteHelpers:
    def test_quote_simple(self) -> None:
        assert _quote("foo") == '"foo"'

    def test_quote_escapes_inner_quote(self) -> None:
        assert _quote('he said "hi"') == '"he said \\"hi\\""'

    def test_quote_escapes_backslash(self) -> None:
        assert _quote("a\\b") == '"a\\\\b"'

    def test_scope_eq_returns_clause(self) -> None:
        assert _scope_eq("metadata_vendor", "Okta") == 'metadata_vendor="Okta"'

    def test_scope_eq_empty_returns_none(self) -> None:
        assert _scope_eq("metadata_vendor", "") is None
        assert _scope_eq("metadata_vendor", None) is None

    def test_scope_eq_or_list_single(self) -> None:
        assert _scope_eq_or_list("ruleid", "MATCH-S00150") == 'ruleid="MATCH-S00150"'

    def test_scope_eq_or_list_multi(self) -> None:
        result = _scope_eq_or_list("ruleid", ["MATCH-S00150", "FIRST-S00021"])
        assert result == '(ruleid="MATCH-S00150" OR ruleid="FIRST-S00021")'

    def test_scope_eq_or_list_empty(self) -> None:
        assert _scope_eq_or_list("ruleid", []) is None
        assert _scope_eq_or_list("ruleid", None) is None


class TestSignalsQuery:
    def test_minimal_filters_out_suppressed(self) -> None:
        # Unsuppressed signals have NO suppressedreasons value in the index —
        # the old `= "[]"` literal matched nothing, so isEmpty() is required.
        q = build_signals_query()
        assert q.startswith("_index=sec_signal")
        assert "where isEmpty(suppressedreasons)" in q
        assert '= "[]"' not in q
        assert "| limit 100" in q

    def test_include_suppressed_omits_filter(self) -> None:
        q = build_signals_query(include_suppressed=True)
        assert "suppressedreasons" not in q

    def test_group_by_suppressed_derives_field(self) -> None:
        # `suppressed` is not an index field — grouping by it raw silently
        # zeroes the scan, so the builder must derive it first.
        q = build_signals_query(include_suppressed=True, group_by=["ruleid", "suppressed"])
        assert '| if(isEmpty(suppressedreasons), "false", "true") as suppressed' in q
        derive_pos = q.index("as suppressed")
        count_pos = q.index("| count by ruleid, suppressed")
        assert derive_pos < count_pos

    def test_group_by_without_suppressed_no_derivation(self) -> None:
        q = build_signals_query(include_suppressed=True, group_by=["ruleid"])
        assert "as suppressed" not in q

    def test_ruleid_scope_filter(self) -> None:
        q = build_signals_query(ruleid="MATCH-S00150")
        assert 'ruleid="MATCH-S00150"' in q
        # ruleid lives in the scope line, not as a `where` clause
        scope, _, _pipes = q.partition("|")
        assert 'ruleid="MATCH-S00150"' in scope

    def test_ruleid_list_uses_or(self) -> None:
        q = build_signals_query(ruleid=["MATCH-S00150", "FIRST-S00021"])
        assert '(ruleid="MATCH-S00150" OR ruleid="FIRST-S00021")' in q

    def test_entity_value_uses_contains(self) -> None:
        q = build_signals_query(entity_value="10.0.0.1")
        assert '| where entities contains "10.0.0.1"' in q

    def test_entity_type_searches_json_substring(self) -> None:
        q = build_signals_query(entity_type="_ip")
        # Type filter looks for the JSON-encoded "type":"_ip" inside the entities array
        assert 'entities contains "\\"type\\":\\"_ip\\""' in q

    def test_severity_min_casts_to_double(self) -> None:
        q = build_signals_query(severity_min=7)
        assert "| todouble(severity) as sev_num" in q
        assert "| where sev_num >= 7" in q

    def test_severity_range(self) -> None:
        q = build_signals_query(severity_min=3, severity_max=7)
        assert "sev_num >= 3" in q
        assert "sev_num <= 7" in q

    def test_mitre_filters_use_full_key_prefix(self) -> None:
        # Anchored on the JSON-encoded key prefix so TA0001 doesn't match TA00010.
        q = build_signals_query(mitre_tactic="TA0001", mitre_technique="T1078")
        assert '| where tags contains "_mitreAttackTactic:TA0001"' in q
        assert '| where tags contains "_mitreAttackTechnique:T1078"' in q
        # Verify the boundary actually keeps the bare ID out of the query string
        assert 'tags contains "TA0001"' not in q
        assert 'tags contains "T1078"' not in q

    def test_group_by_entity_value_extracts_json(self) -> None:
        q = build_signals_query(group_by=["entity_value"])
        assert '| json field=entities "[0].value" as entity_value' in q
        assert '| json field=entities "[0].type" as entity_type' in q
        assert "| count by entity_value" in q
        assert "| sort by _count desc" in q

    def test_group_by_plain_field_skips_json_extract(self) -> None:
        q = build_signals_query(group_by=["ruleid", "rulename"])
        assert "json field=entities" not in q
        assert "| count by ruleid, rulename" in q

    def test_extra_filter_appended_to_scope(self) -> None:
        q = build_signals_query(extra_filter='attackstage="Exfiltration"')
        scope, _, _pipes = q.partition("|")
        assert 'attackstage="Exfiltration"' in scope

    def test_extra_pipe_precedes_the_limit(self) -> None:
        # A `where` in extra_pipe must narrow the FULL result set; after
        # `| limit N` it filtered only the first N rows (2026-09-03 review).
        q = build_signals_query(extra_pipe="| where severity > 5", limit=100)
        assert q.index("| where severity > 5") < q.index("| limit 100")
        assert q.rstrip().endswith("| limit 100")

    def test_extra_pipe_precedes_limit_in_every_builder(self) -> None:
        from sumologic_mcp.tools.cse_search import (
            build_endpoint_query, build_failures_query, build_pivot_query,
            build_records_query,
        )
        for q in (
            build_records_query(extra_pipe="| where x=1", limit=7),
            build_endpoint_query(extra_pipe="| where x=1", limit=7),
            build_failures_query(extra_pipe="| where x=1", limit=7),
            build_failures_query(compare_to_success=True, extra_pipe="| where x=1", limit=7),
            build_pivot_query("10.0.0.1", extra_pipe="| where x=1", limit=7),
        ):
            assert q.index("| where x=1") < q.index("| limit 7"), q

    def test_extra_pipe_without_leading_pipe_gets_one(self) -> None:
        q = build_signals_query(extra_pipe="fields ruleid")
        assert "| fields ruleid" in q


class TestRecordsQuery:
    def test_default_wildcard_index(self) -> None:
        q = build_records_query()
        assert q.startswith("_index=sec_record_*")

    def test_custom_index(self) -> None:
        q = build_records_query(index="sec_record_audit")
        assert q.startswith("_index=sec_record_audit")

    def test_metadata_filters_use_lowercase_fields(self) -> None:
        q = build_records_query(vendor="Okta", product="SSO", mapper_name="Okta Auth")
        assert 'metadata_vendor="Okta"' in q
        assert 'metadata_product="SSO"' in q
        assert 'metadata_mappername="Okta Auth"' in q

    def test_success_true_unquoted(self) -> None:
        q = build_records_query(success=True)
        assert "success=true" in q
        assert 'success="true"' not in q

    def test_success_false_unquoted(self) -> None:
        q = build_records_query(success=False)
        assert "success=false" in q

    def test_success_none_omits(self) -> None:
        q = build_records_query(success=None)
        assert "success=" not in q

    def test_group_by_aggregation(self) -> None:
        q = build_records_query(group_by=["user_username", "srcdevice_ip"])
        assert "| count by user_username, srcdevice_ip" in q
        assert "| sort by _count desc" in q


class TestFailuresQuery:
    def test_basic_defaults(self) -> None:
        q = build_failures_query()
        assert q.startswith("_index=sec_record_failure")
        assert "| count by _sourcecategory" in q
        assert "| limit 50" in q

    def test_custom_group_by(self) -> None:
        q = build_failures_query(group_by="metadata_mappername")
        assert "| count by metadata_mappername" in q

    def test_compare_to_success_uses_full_record_set(self) -> None:
        q = build_failures_query(compare_to_success=True)
        assert q.startswith("_index=sec_record_*")
        assert 'if(_view = "sec_record_failure", 1, 0) as is_failure' in q
        assert "sum(is_failure) as failures" in q
        assert "failures / total * 100 as failure_pct" in q


class TestEndpointQuery:
    def test_scoped_to_endpoint_partition(self) -> None:
        q = build_endpoint_query()
        assert q.startswith("_index=sec_record_endpoint")

    def test_process_filters_use_baseimage(self) -> None:
        q = build_endpoint_query(
            process_name="/usr/bin/powershell",
            parent_process_name="/usr/bin/winword",
        )
        assert 'baseimage="/usr/bin/powershell"' in q
        assert 'parentbaseimage="/usr/bin/winword"' in q

    def test_commandline_uses_substring_match(self) -> None:
        q = build_endpoint_query(commandline_contains="EncodedCommand")
        assert '| where commandline matches "*EncodedCommand*"' in q

    def test_parent_commandline_substring(self) -> None:
        q = build_endpoint_query(parent_commandline_contains="rundll32")
        assert '| where parentcommandline matches "*rundll32*"' in q

    def test_file_filters_exact_match(self) -> None:
        q = build_endpoint_query(file_path="C:\\Windows\\Temp\\evil.exe")
        # Backslashes get escaped via _quote
        assert "file_path=" in q
        assert 'C:\\\\Windows\\\\Temp\\\\evil.exe' in q


class TestPivotQuery:
    def test_ip_pivot_uses_ip_fields(self) -> None:
        q = build_pivot_query("10.0.51.220", type="ip")
        assert "_index=sec_record_*" in q
        assert 'srcdevice_ip="10.0.51.220"' in q
        assert 'device_ip="10.0.51.220"' in q
        assert 'dstdevice_ip="10.0.51.220"' in q
        # Should not include user/file fields
        assert "user_username" not in q

    def test_user_pivot_uses_user_fields(self) -> None:
        q = build_pivot_query("jdoe", type="user")
        assert 'user_username="jdoe"' in q
        assert 'targetuser_username="jdoe"' in q
        assert 'user_email="jdoe"' in q
        assert "srcdevice_ip" not in q

    def test_unknown_type_falls_back_to_all_fields(self) -> None:
        q = build_pivot_query("foo", type="bogus")
        # Falls back to OR across every known entity-field set
        assert "srcdevice_ip" in q
        assert "user_username" in q
        assert "device_hostname" in q

    def test_no_type_searches_all(self) -> None:
        q = build_pivot_query("foo")
        assert "srcdevice_ip" in q
        assert "user_username" in q

    def test_breakdown_pipes(self) -> None:
        q = build_pivot_query("10.0.0.1", type="ip")
        assert "| count by _view, normalizedaction" in q
        assert "| sort by _count desc" in q
        assert "| limit 100" in q

    def test_case_insensitive_type(self) -> None:
        q = build_pivot_query("10.0.0.1", type="IP")
        assert 'srcdevice_ip="10.0.0.1"' in q


class TestClampLimit:
    def test_within_range_passthrough(self) -> None:
        assert _clamp_limit(100) == 100

    def test_below_min_clamped_up(self) -> None:
        assert _clamp_limit(0) == _LIMIT_MIN
        assert _clamp_limit(-5) == _LIMIT_MIN

    def test_above_max_clamped_down(self) -> None:
        assert _clamp_limit(_LIMIT_MAX + 1) == _LIMIT_MAX
        assert _clamp_limit(999_999) == _LIMIT_MAX

    def test_clamp_applied_in_signals_builder(self) -> None:
        q = build_signals_query(limit=999_999)
        assert f"| limit {_LIMIT_MAX}" in q
        assert "| limit 999999" not in q

    def test_clamp_applied_in_pivot_builder(self) -> None:
        q = build_pivot_query("10.0.0.1", type="ip", limit=0)
        assert f"| limit {_LIMIT_MIN}" in q

    def test_clamp_applied_in_failures_builder(self) -> None:
        q = build_failures_query(limit=999_999)
        assert f"| limit {_LIMIT_MAX}" in q


class TestValidatePivotType:
    def test_empty_type_no_warning(self) -> None:
        assert validate_pivot_type(None) is None
        assert validate_pivot_type("") is None

    def test_known_type_no_warning(self) -> None:
        assert validate_pivot_type("ip") is None
        assert validate_pivot_type("user") is None
        assert validate_pivot_type("HOSTNAME") is None  # case-insensitive

    def test_whitespace_trimmed(self) -> None:
        assert validate_pivot_type("  ip  ") is None

    def test_unknown_type_returns_warning(self) -> None:
        warning = validate_pivot_type("ips")  # plural typo
        assert warning is not None
        assert "'ips'" in warning
        assert "ip" in warning  # mentions valid types

    def test_warning_lists_valid_types(self) -> None:
        warning = validate_pivot_type("bogus")
        assert warning is not None
        for valid in ("ip", "user", "hostname", "domain", "hash"):
            assert valid in warning
