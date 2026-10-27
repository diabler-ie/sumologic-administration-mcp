"""Unit tests for CSE shared helpers: query parsing, filtering, and time range logic."""

from __future__ import annotations

import pytest

from sumologic_mcp.tools.cse_common import (
    _API_SAFE_Q_FIELDS,
    _build_query_string,
    _filter_by_q,
    _filter_by_time,
    _normalize_value,
    _parse_q_clauses,
)


class TestBuildQueryString:
    def test_encodes_single_param(self) -> None:
        assert _build_query_string({"q": "status:new"}) == "q=status%3Anew"

    def test_skips_empty_values(self) -> None:
        assert _build_query_string({"q": "", "limit": 10}) == "limit=10"

    def test_skips_none_values(self) -> None:
        assert _build_query_string({"q": None, "limit": 10}) == "limit=10"

    def test_empty_dict(self) -> None:
        assert _build_query_string({}) == ""

    def test_all_empty(self) -> None:
        assert _build_query_string({"q": "", "x": None}) == ""

    def test_multiple_params(self) -> None:
        result = _build_query_string({"q": "status:new", "sortBy": "created"})
        assert "q=status%3Anew" in result
        assert "sortBy=created" in result
        assert "&" in result


class TestNormalizeValue:
    def test_lowercases(self) -> None:
        assert _normalize_value("True Positive") == "true positive"

    def test_underscores_become_spaces(self) -> None:
        assert _normalize_value("true_positive") == "true positive"

    def test_combined(self) -> None:
        assert _normalize_value("False_Positive") == "false positive"

    def test_already_normalized(self) -> None:
        assert _normalize_value("closed") == "closed"


class TestParseQClauses:
    def test_empty_string(self) -> None:
        api_q, filters = _parse_q_clauses("")
        assert api_q == ""
        assert filters == []

    def test_bare_text_passes_through(self) -> None:
        api_q, filters = _parse_q_clauses("mofcomp")
        assert api_q == "mofcomp"
        assert filters == []

    def test_api_safe_field(self) -> None:
        api_q, filters = _parse_q_clauses("status:new")
        assert api_q == 'status:"new"'
        assert filters == []

    def test_api_safe_field_canonicalizes_case(self) -> None:
        # Server rejects wrong-case field names with HTTP 400.
        api_q, filters = _parse_q_clauses("Status:new")
        assert api_q == 'status:"new"'
        assert filters == []

    def test_lowercase_field_canonicalized(self) -> None:
        # `ruleid` lowercase → server 400; parser should fix this.
        api_q, filters = _parse_q_clauses("ruleid:MATCH-S00150")
        assert api_q == 'ruleId:"MATCH-S00150"'

    def test_hyphenated_value_gets_quoted(self) -> None:
        # Unquoted hyphenated values are mis-parsed by the DSL → silent zero.
        api_q, filters = _parse_q_clauses("ruleId:MATCH-S00150")
        assert api_q == 'ruleId:"MATCH-S00150"'
        assert filters == []

    def test_multiple_api_safe_fields(self) -> None:
        api_q, filters = _parse_q_clauses("status:new severity:HIGH")
        assert 'status:"new"' in api_q
        assert 'severity:"HIGH"' in api_q
        assert filters == []

    def test_with_and_keyword(self) -> None:
        api_q, filters = _parse_q_clauses("status:new AND severity:HIGH")
        assert 'status:"new"' in api_q
        assert 'severity:"HIGH"' in api_q
        assert filters == []

    def test_quoted_value(self) -> None:
        api_q, filters = _parse_q_clauses('name:"Threat Intel"')
        assert 'name:"Threat Intel"' in api_q
        assert filters == []

    def test_numeric_value_passes_unquoted(self) -> None:
        # Bare numbers, booleans, and operator forms must pass through unquoted.
        api_q, _ = _parse_q_clauses("severity:5")
        assert api_q == "severity:5"

    def test_boolean_value_passes_unquoted(self) -> None:
        api_q, _ = _parse_q_clauses("suppressed:false")
        assert api_q == "suppressed:false"

    def test_comparison_operator_passes_unquoted(self) -> None:
        api_q, _ = _parse_q_clauses("severity:>5")
        assert api_q == "severity:>5"

    def test_range_passes_unquoted(self) -> None:
        api_q, _ = _parse_q_clauses("confidence:5..10")
        assert api_q == "confidence:5..10"

    def test_in_operator_with_spaces_and_commas_passes_intact(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        # The tokenizer must consume the whole balanced-paren value — a plain
        # \S+ would split at the internal space and silently drop the tail.
        api_q, unknown = _parse_q_clauses(
            'category:in("Threat Intelligence","Auth")',
            allowed_fields=_API_SAFE_Q_FIELDS_RULES,
        )
        assert api_q == 'category:in("Threat Intelligence","Auth")'
        assert unknown == []

    def test_contains_operator_with_space_passes_intact(self) -> None:
        api_q, unknown = _parse_q_clauses('name:contains("foo bar")')
        assert api_q == 'name:contains("foo bar")'
        assert unknown == []

    def test_in_operator_without_spaces_passes_unquoted(self) -> None:
        api_q, _ = _parse_q_clauses('status:in("new","closed")')
        assert api_q == 'status:in("new","closed")'

    def test_operator_value_mixed_with_other_clauses(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        api_q, unknown = _parse_q_clauses(
            'category:in("Threat Intelligence","Auth") enabled:true',
            allowed_fields=_API_SAFE_Q_FIELDS_RULES,
        )
        assert 'category:in("Threat Intelligence","Auth")' in api_q
        assert "enabled:true" in api_q
        assert unknown == []

    def test_dotted_field_in_api_safe_set(self) -> None:
        dotted_fields = [f for f in _API_SAFE_Q_FIELDS if "." in f]
        assert len(dotted_fields) > 0, "Expected at least one dotted field in _API_SAFE_Q_FIELDS"
        for field in dotted_fields:
            api_q, filters = _parse_q_clauses(f"{field}:test")
            assert f'{field}:"test"' in api_q
            assert filters == []

    def test_unknown_field_becomes_client_filter(self) -> None:
        api_q, filters = _parse_q_clauses("unknownField:somevalue")
        assert api_q == ""
        assert filters == [("unknownField", "somevalue")]

    def test_mixed_api_and_client_fields(self) -> None:
        api_q, filters = _parse_q_clauses("status:new customThing:abc")
        assert 'status:"new"' in api_q
        assert ("customThing", "abc") in filters

    def test_common_fields_are_api_safe(self) -> None:
        for field in ("name", "ruleId", "tag", "entity.hostname", "entity.ip",
                      "resolution", "insightId", "readableId"):
            api_q, filters = _parse_q_clauses(f"{field}:testval")
            assert f'{field}:"testval"' in api_q, f"{field} should be API-safe"
            assert filters == [], f"{field} should not produce client filters"


class TestParseQClausesNegation:
    """`-field:value` is the CSE DSL's negation (spec: bulk-update filter
    examples). It used to parse as an unknown field named `-status`, which
    became a client-side filter that matched nothing — a silent zero."""

    def test_negated_api_field_forwarded_quoted(self) -> None:
        api_q, filters = _parse_q_clauses("-status:closed")
        assert api_q == '-status:"closed"'
        assert filters == []

    def test_negated_quoted_value(self) -> None:
        api_q, filters = _parse_q_clauses('-status:"closed"')
        assert api_q == '-status:"closed"'
        assert filters == []

    def test_negated_field_canonicalizes_case(self) -> None:
        api_q, _ = _parse_q_clauses('-RULEID:"MATCH-S00150"')
        assert api_q == '-ruleId:"MATCH-S00150"'

    def test_negated_operator_value_stays_unquoted(self) -> None:
        api_q, _ = _parse_q_clauses("-severity:>5")
        assert api_q == "-severity:>5"

    def test_negation_mixed_with_positive_clauses(self) -> None:
        api_q, filters = _parse_q_clauses('status:new -assignee:"bob" customThing:abc')
        assert 'status:"new"' in api_q
        assert '-assignee:"bob"' in api_q
        assert filters == [("customThing", "abc")]

    def test_negated_unknown_field_raises_legibly(self) -> None:
        with pytest.raises(ValueError) as exc:
            _parse_q_clauses('-assignedTo:"bob"')
        msg = str(exc.value)
        assert "-assignedTo" in msg
        assert "assignee" in msg  # lists the valid fields so the caller can fix it

    def test_negated_unknown_field_respects_endpoint_field_set(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        with pytest.raises(ValueError) as exc:
            _parse_q_clauses("-hostname:foo", allowed_fields=_API_SAFE_Q_FIELDS_RULES)
        assert "ruleSource" in str(exc.value)

    def test_hyphen_inside_field_name_is_not_negation(self) -> None:
        api_q, filters = _parse_q_clauses("foo-bar:x")
        assert api_q == ""
        assert filters == [("foo-bar", "x")]

    def test_negative_number_value_is_a_value(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        api_q, _ = _parse_q_clauses("score:-5", allowed_fields=_API_SAFE_Q_FIELDS_RULES)
        assert api_q == "score:-5"


class TestParseQClausesPerEndpoint:
    """Verify per-endpoint allowed_fields arg routes correctly."""

    def test_rules_field_set_accepts_ruletype(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        api_q, unknown = _parse_q_clauses(
            "ruleType:MATCH", allowed_fields=_API_SAFE_Q_FIELDS_RULES
        )
        assert 'ruleType:"MATCH"' in api_q
        assert unknown == []

    def test_rules_field_set_canonicalizes_case(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        api_q, _ = _parse_q_clauses(
            "rulesource:user", allowed_fields=_API_SAFE_Q_FIELDS_RULES
        )
        assert 'ruleSource:"user"' in api_q

    def test_rules_field_set_rejects_entity_field(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        # `hostname` is valid for entities but NOT for rules
        api_q, unknown = _parse_q_clauses(
            "hostname:foo", allowed_fields=_API_SAFE_Q_FIELDS_RULES
        )
        assert api_q == ""
        assert unknown == [("hostname", "foo")]

    def test_entities_field_set_accepts_hostname(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_ENTITIES
        api_q, unknown = _parse_q_clauses(
            "hostname:web-01", allowed_fields=_API_SAFE_Q_FIELDS_ENTITIES
        )
        # Hyphenated value gets auto-quoted to dodge the silent-zero bug
        assert 'hostname:"web-01"' in api_q
        assert unknown == []

    def test_entities_field_set_canonicalizes_activityscore(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_ENTITIES
        api_q, _ = _parse_q_clauses(
            "activityscore:>5", allowed_fields=_API_SAFE_Q_FIELDS_ENTITIES
        )
        # Operator value passes unquoted, field name gets canonical case
        assert "activityScore:>5" in api_q

    def test_log_mappings_field_set_accepts_vendor(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_LOG_MAPPINGS
        api_q, unknown = _parse_q_clauses(
            'vendor:"Microsoft"', allowed_fields=_API_SAFE_Q_FIELDS_LOG_MAPPINGS
        )
        assert 'vendor:"Microsoft"' in api_q
        assert unknown == []

    def test_log_mappings_field_set_canonicalizes_record_count(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_LOG_MAPPINGS
        api_q, _ = _parse_q_clauses(
            "recordcount24h:>1000", allowed_fields=_API_SAFE_Q_FIELDS_LOG_MAPPINGS
        )
        assert "recordCount24H:>1000" in api_q

    def test_list_items_field_set_accepts_listname(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_LIST_ITEMS
        api_q, unknown = _parse_q_clauses(
            'listName:"corporate_egress_ips"',
            allowed_fields=_API_SAFE_Q_FIELDS_LIST_ITEMS,
        )
        assert 'listName:"corporate_egress_ips"' in api_q
        assert unknown == []

    def test_list_items_field_set_rejects_rule_field(self) -> None:
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_LIST_ITEMS
        # `ruleType` is valid for rules, not match-list-items
        api_q, unknown = _parse_q_clauses(
            "ruleType:MATCH", allowed_fields=_API_SAFE_Q_FIELDS_LIST_ITEMS
        )
        assert api_q == ""
        assert unknown == [("ruleType", "MATCH")]

    def test_default_field_set_preserves_signals_insights(self) -> None:
        """No allowed_fields arg = signals+insights union (back-compat)."""
        api_q, unknown = _parse_q_clauses("ruleId:MATCH-S00150 insightId:abc")
        assert 'ruleId:"MATCH-S00150"' in api_q
        assert 'insightId:"abc"' in api_q
        assert unknown == []

    def test_custom_field_set_quotes_hyphenated_value(self) -> None:
        """The hyphenated-value auto-quote bug fix applies to custom field sets."""
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        api_q, _ = _parse_q_clauses(
            'name:MATCH-S00150', allowed_fields=_API_SAFE_Q_FIELDS_RULES,
        )
        # Auto-quoting prevents the DSL from parsing `-` as an operator
        assert 'name:"MATCH-S00150"' in api_q

    def test_custom_field_set_passes_operators_unquoted(self) -> None:
        """Numeric/boolean/range/comparison operators bypass auto-quoting."""
        from sumologic_mcp.tools.cse_common import _API_SAFE_Q_FIELDS_RULES
        # Numeric operator
        api_q, _ = _parse_q_clauses(
            "score:>5", allowed_fields=_API_SAFE_Q_FIELDS_RULES
        )
        assert "score:>5" in api_q
        # Boolean
        api_q, _ = _parse_q_clauses(
            "enabled:true", allowed_fields=_API_SAFE_Q_FIELDS_RULES
        )
        assert "enabled:true" in api_q
        # Range
        api_q, _ = _parse_q_clauses(
            "severity:5..10", allowed_fields=_API_SAFE_Q_FIELDS_RULES
        )
        assert "severity:5..10" in api_q


class TestNormalizeQFilter:
    """Verify the helper that decides between proceed / warn / error."""

    def test_empty_q_returns_clean(self) -> None:
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter("", _API_SAFE_Q_FIELDS_RULES)
        assert api_q == ""
        assert extra is None
        assert error is None

    def test_all_valid_returns_clean(self) -> None:
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter(
            'name:"foo" enabled:true', _API_SAFE_Q_FIELDS_RULES,
        )
        assert 'name:"foo"' in api_q
        assert "enabled:true" in api_q
        assert extra is None
        assert error is None

    def test_partial_unknown_emits_warning(self) -> None:
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter(
            "name:foo bogusField:bar", _API_SAFE_Q_FIELDS_RULES,
        )
        assert 'name:"foo"' in api_q  # the valid one survives
        assert error is None
        assert extra is not None
        assert "warning" in extra
        assert "bogusField" in extra["warning"]

    def test_all_unknown_returns_error(self) -> None:
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter(
            "bogus1:foo bogus2:bar", _API_SAFE_Q_FIELDS_RULES,
        )
        assert api_q == ""
        assert extra is None
        assert error is not None
        assert "bogus1" in error
        assert "bogus2" in error
        # Mentions valid fields so users can self-correct
        assert "ruleType" in error or "ruleSource" in error

    def test_bare_text_passes_through(self) -> None:
        """Bare text (no field:value) is passed to the API unchanged, not errored."""
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter(
            "just some search text", _API_SAFE_Q_FIELDS_RULES,
        )
        assert api_q == "just some search text"
        assert extra is None
        assert error is None

    def test_typo_of_actual_field_errors(self) -> None:
        """The footgun: user types 'rule_name' (wrong) instead of 'name'."""
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter(
            'rule_name:"Brute Force"', _API_SAFE_Q_FIELDS_RULES,
        )
        # Refuse, don't silently full-fetch
        assert api_q == ""
        assert error is not None
        assert "rule_name" in error

    def test_negated_valid_field_is_forwarded(self) -> None:
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter(
            '-ruleSource:"user" enabled:true', _API_SAFE_Q_FIELDS_RULES,
        )
        assert '-ruleSource:"user"' in api_q
        assert "enabled:true" in api_q
        assert extra is None
        assert error is None

    def test_negated_unknown_field_errors_even_beside_valid_clauses(self) -> None:
        """Dropping an exclusion silently widens the result, so unlike a
        dropped positive clause it must not degrade to a warning."""
        from sumologic_mcp.tools.cse_common import (
            _API_SAFE_Q_FIELDS_RULES, _normalize_q_filter,
        )
        api_q, extra, error = _normalize_q_filter(
            'enabled:true -bogus:"x"', _API_SAFE_Q_FIELDS_RULES,
        )
        assert api_q == ""
        assert extra is None
        assert error is not None
        assert "-bogus" in error


class TestFilterByQ:
    def test_empty_clauses_returns_all(self) -> None:
        items = [{"a": 1}, {"a": 2}]
        assert _filter_by_q(items, []) == items

    def test_exact_match(self) -> None:
        items = [{"status": "new"}, {"status": "closed"}]
        result = _filter_by_q(items, [("status", "new")])
        assert result == [{"status": "new"}]

    def test_case_insensitive(self) -> None:
        items = [{"status": "New"}, {"status": "closed"}]
        result = _filter_by_q(items, [("status", "new")])
        assert len(result) == 1
        assert result[0]["status"] == "New"

    def test_underscore_normalization(self) -> None:
        items = [
            {"resolution": "True Positive"},
            {"resolution": "False Positive"},
        ]
        result = _filter_by_q(items, [("resolution", "true_positive")])
        assert len(result) == 1
        assert result[0]["resolution"] == "True Positive"

    def test_dict_valued_field(self) -> None:
        items = [
            {"status": {"name": "closed", "displayName": "Closed"}},
            {"status": {"name": "new", "displayName": "New"}},
        ]
        result = _filter_by_q(items, [("status", "closed")])
        assert len(result) == 1
        assert result[0]["status"]["name"] == "closed"

    def test_missing_field_excluded(self) -> None:
        items = [{"name": "alpha"}, {"other": "beta"}]
        result = _filter_by_q(items, [("name", "alpha")])
        assert len(result) == 1

    def test_multiple_clauses_all_must_match(self) -> None:
        items = [
            {"status": "new", "severity": "HIGH"},
            {"status": "new", "severity": "LOW"},
            {"status": "closed", "severity": "HIGH"},
        ]
        result = _filter_by_q(items, [("status", "new"), ("severity", "HIGH")])
        assert len(result) == 1
        assert result[0] == {"status": "new", "severity": "HIGH"}

    def test_no_matches(self) -> None:
        items = [{"status": "new"}]
        result = _filter_by_q(items, [("status", "closed")])
        assert result == []


class TestFilterByTimeInstants:
    """Bounds and timestamps compare as instants, not as string prefixes."""

    def test_offset_bearing_bound_is_honoured(self) -> None:
        items = [
            {"id": "a", "created": "2026-05-01T08:00:00Z"},
            {"id": "b", "created": "2026-05-01T06:00:00Z"},
        ]
        # 09:00+02:00 is 07:00Z: "a" (08:00Z) is inside, "b" (06:00Z) is not.
        # The old prefix compare saw "08:00:00" < "09:00:00+02:00" and
        # dropped "a".
        result = _filter_by_time(
            items, from_time="2026-05-01T09:00:00+02:00", to_time="", time_field="created",
        )
        assert [i["id"] for i in result] == ["a"]

    def test_offset_bearing_upper_bound(self) -> None:
        items = [{"id": "a", "created": "2026-05-01T08:00:00Z"}]
        # 03:30-05:00 is 08:30Z — "a" is before it.
        result = _filter_by_time(
            items, from_time="", to_time="2026-05-01T03:30:00-05:00", time_field="created",
        )
        assert [i["id"] for i in result] == ["a"]
        result = _filter_by_time(
            items, from_time="", to_time="2026-05-01T02:30:00-05:00", time_field="created",
        )
        assert result == []

    def test_item_timestamp_shapes(self) -> None:
        from datetime import datetime, timezone
        ten_utc = datetime(2026, 5, 1, 10, tzinfo=timezone.utc)
        items = [
            {"id": "z-nanos", "created": "2026-05-01T10:00:00.123456789Z"},
            {"id": "offset", "created": "2026-05-01T12:00:00+02:00"},
            {"id": "naive", "created": "2026-05-01T10:00:00"},
            {"id": "epoch-ms", "created": int(ten_utc.timestamp() * 1000)},
            {"id": "epoch-s", "created": int(ten_utc.timestamp())},
            {"id": "late", "created": "2026-05-01T11:00:00Z"},
        ]
        result = _filter_by_time(
            items, from_time="2026-05-01T09:30:00Z", to_time="2026-05-01T10:30:00Z",
            time_field="created",
        )
        assert [i["id"] for i in result] == ["z-nanos", "offset", "naive", "epoch-ms", "epoch-s"]

    def test_relative_bounds_resolve_in_utc(self) -> None:
        from datetime import datetime, timedelta, timezone
        hour_ago = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        items = [{"id": "h", "created": hour_ago}]
        assert _filter_by_time(items, from_time="-2h", to_time="now", time_field="created") == items
        assert _filter_by_time(items, from_time="-30m", to_time="now", time_field="created") == []

    def test_unparseable_timestamp_is_kept_and_logged(self, caplog) -> None:
        items = [
            {"id": "x", "created": "yesterday-ish"},
            {"id": "y", "created": "2026-05-01T10:00:00Z"},
        ]
        result = _filter_by_time(
            items, from_time="2026-06-01T00:00:00", to_time="", time_field="created",
        )
        assert [i["id"] for i in result] == ["x"]
        assert "unparseable" in caplog.text

    def test_invalid_bound_raises_legibly(self) -> None:
        with pytest.raises(ValueError, match="from_time='last tuesday'"):
            _filter_by_time(
                [{"created": "2026-05-01T10:00:00"}], from_time="last tuesday", to_time="",
                time_field="created",
            )


@pytest.mark.parametrize("timestamp", ["99999999999999999999", 10**400, float("inf"), float("nan")])
def test_out_of_range_numeric_timestamp_keeps_the_row(timestamp):
    items = [{"id": "malformed", "created": timestamp}]
    assert _filter_by_time(items, from_time="2026-05-01T00:00:00Z", to_time="") == items


class TestFilterByTime:
    @pytest.fixture
    def timestamped_items(self) -> list[dict]:
        return [
            {"id": "1", "created": "2026-05-01T10:00:00"},
            {"id": "2", "created": "2026-05-03T10:00:00"},
            {"id": "3", "created": "2026-05-05T10:00:00"},
            {"id": "4", "created": "2026-05-07T10:00:00"},
        ]

    def test_from_time_only(self, timestamped_items: list[dict]) -> None:
        result = _filter_by_time(
            timestamped_items,
            from_time="2026-05-04T00:00:00",
            to_time="",
            time_field="created",
        )
        ids = [i["id"] for i in result]
        assert ids == ["3", "4"]

    def test_to_time_only(self, timestamped_items: list[dict]) -> None:
        result = _filter_by_time(
            timestamped_items,
            from_time="",
            to_time="2026-05-04T00:00:00",
            time_field="created",
        )
        ids = [i["id"] for i in result]
        assert ids == ["1", "2"]

    def test_both_bounds(self, timestamped_items: list[dict]) -> None:
        result = _filter_by_time(
            timestamped_items,
            from_time="2026-05-02T00:00:00",
            to_time="2026-05-06T00:00:00",
            time_field="created",
        )
        ids = [i["id"] for i in result]
        assert ids == ["2", "3"]

    def test_no_bounds_returns_all(self, timestamped_items: list[dict]) -> None:
        result = _filter_by_time(timestamped_items, from_time="", to_time="")
        assert len(result) == len(timestamped_items)

    def test_auto_detects_created_field(self, timestamped_items: list[dict]) -> None:
        result = _filter_by_time(
            timestamped_items,
            from_time="2026-05-06T00:00:00",
            to_time="",
        )
        assert len(result) == 1
        assert result[0]["id"] == "4"

    def test_auto_detects_timestamp_field(self) -> None:
        items = [
            {"id": "1", "timestamp": "2026-05-01T10:00:00"},
            {"id": "2", "timestamp": "2026-05-05T10:00:00"},
        ]
        result = _filter_by_time(items, from_time="2026-05-03T00:00:00", to_time="")
        assert len(result) == 1
        assert result[0]["id"] == "2"

    def test_no_timestamp_field_returns_all(self) -> None:
        items = [{"id": "1", "name": "no-time-here"}]
        result = _filter_by_time(items, from_time="2026-05-01T00:00:00", to_time="")
        assert result == items

    def test_empty_items(self) -> None:
        result = _filter_by_time([], from_time="2026-05-01T00:00:00", to_time="")
        assert result == []

    def test_items_with_missing_time_value_skipped(self) -> None:
        items = [
            {"id": "1", "created": "2026-05-05T10:00:00"},
            {"id": "2", "created": ""},
            {"id": "3", "created": "2026-05-07T10:00:00"},
        ]
        result = _filter_by_time(items, from_time="2026-05-01T00:00:00", to_time="")
        ids = [i["id"] for i in result]
        assert ids == ["1", "3"]

    def test_microseconds_trimmed(self) -> None:
        items = [
            {"id": "1", "created": "2026-05-05T10:00:00.123456"},
            {"id": "2", "created": "2026-05-07T10:00:00.789012"},
        ]
        result = _filter_by_time(
            items,
            from_time="2026-05-06T00:00:00",
            to_time="",
            time_field="created",
        )
        assert len(result) == 1
        assert result[0]["id"] == "2"


