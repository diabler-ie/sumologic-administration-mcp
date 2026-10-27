"""Unit tests for window-size parsing and override-field helpers in cse_rules."""

from __future__ import annotations

import pytest

from sumologic_mcp.tools.cse_rules import (
    _builtin_rule_error,
    _parse_window_size,
    _to_window_enum,
    _normalize_rule_for_put,
    _rule_type_to_path,
    _OVERRIDE_FIELDS_BY_TYPE,
    _COMMON_OVERRIDE_FIELDS,
    _RULE_TYPE_TO_PATH,
)


class TestRuleTypeToPath:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("match", "match"),
            ("MATCH", "match"),
            ("threshold", "threshold"),
            ("templated", "templated"),
            ("templated match", "templated"),
            ("templated_match", "templated"),
            ("templatedMatch", "templated"),
            ("chain", "chain"),
            ("aggregation", "aggregation"),
            ("first seen", "first-seen"),
            ("first_seen", "first-seen"),
            ("first-seen", "first-seen"),
            ("FIRST-SEEN", "first-seen"),
            ("firstseen", "first-seen"),
            ("outlier", "outlier"),
        ],
    )
    def test_separator_and_case_variants_resolve(self, raw: str, expected: str) -> None:
        assert _rule_type_to_path(raw) == expected

    def test_unknown_type_returns_none(self) -> None:
        assert _rule_type_to_path("banana") is None
        assert _rule_type_to_path("") is None

    def test_map_keys_are_collapsed_forms(self) -> None:
        # Keys must be lower-case with no separators so normalization works.
        for key in _RULE_TYPE_TO_PATH:
            assert key == key.lower()
            assert not any(c in key for c in " _-")


class TestParseWindowSize:
    @pytest.mark.parametrize(
        "raw,expected_ms,expected_name",
        [
            ("15m", 15 * 60_000, "15 Minutes"),
            ("1m", 60_000, "1 Minute"),
            ("1h", 3_600_000, "1 Hour"),
            ("24h", 86_400_000, "24 Hours"),
            ("7d", 7 * 86_400_000, "7 Days"),
            ("30s", 30_000, "30 Seconds"),
        ],
    )
    def test_parses_suffixed_durations(self, raw: str, expected_ms: int, expected_name: str) -> None:
        ms, name = _parse_window_size(raw)
        assert ms == expected_ms
        assert name == expected_name

    def test_raw_milliseconds_pass_through(self) -> None:
        ms, name = _parse_window_size("3600000")
        assert ms == 3_600_000
        assert name == "1 Hour"

    def test_raw_milliseconds_odd_value_falls_back_to_ms_unit(self) -> None:
        ms, name = _parse_window_size("12345")
        assert ms == 12345
        assert name.endswith("ms")

    def test_whitespace_tolerated(self) -> None:
        ms, _ = _parse_window_size("  1h  ")
        assert ms == 3_600_000

    def test_invalid_unit_raises(self) -> None:
        with pytest.raises(ValueError):
            _parse_window_size("5y")

    def test_invalid_gibberish_raises(self) -> None:
        with pytest.raises(ValueError):
            _parse_window_size("abc")


class TestToWindowEnum:
    @pytest.mark.parametrize(
        "raw,expected_enum",
        [
            ("5m", "T05M"),
            ("10m", "T10M"),
            ("30m", "T30M"),
            ("1h", "T60M"),
            ("12h", "T12H"),
            ("24h", "T24H"),
            ("1d", "T24H"),
            ("5d", "T05D"),
        ],
    )
    def test_known_shortcuts_return_enum(self, raw: str, expected_enum: str) -> None:
        enum, ms = _to_window_enum(raw)
        assert enum == expected_enum
        assert ms is None

    def test_already_enum_passes_through(self) -> None:
        enum, ms = _to_window_enum("T24H")
        assert enum == "T24H"
        assert ms is None

    def test_lowercase_enum_gets_uppercased(self) -> None:
        enum, _ = _to_window_enum("t60m")
        assert enum == "T60M"

    def test_custom_duration_returns_custom_plus_ms(self) -> None:
        enum, ms = _to_window_enum("2h")
        assert enum == "CUSTOM"
        assert ms == str(2 * 3_600_000)

    def test_invalid_raises(self) -> None:
        with pytest.raises(ValueError):
            _to_window_enum("banana")


class TestNormalizeRuleForPut:
    def test_known_ms_becomes_enum(self) -> None:
        out = _normalize_rule_for_put({"windowSize": 3_600_000, "name": "x"})
        assert out["windowSize"] == "T60M"
        assert "windowSizeMilliseconds" not in out
        assert out["name"] == "x"

    def test_unknown_ms_becomes_custom(self) -> None:
        out = _normalize_rule_for_put({"windowSize": 7_200_000})
        assert out["windowSize"] == "CUSTOM"
        assert out["windowSizeMilliseconds"] == "7200000"

    def test_already_enum_passes_through(self) -> None:
        out = _normalize_rule_for_put({"windowSize": "T24H"})
        assert out["windowSize"] == "T24H"

    def test_no_window_size_passes_through(self) -> None:
        out = _normalize_rule_for_put({"name": "x", "score": 5})
        assert out == {"name": "x", "score": 5}

    def test_does_not_mutate_input(self) -> None:
        original = {"windowSize": 3_600_000}
        _normalize_rule_for_put(original)
        assert original["windowSize"] == 3_600_000


class TestOverrideFieldValidation:
    def test_all_path_segments_have_override_fields(self) -> None:
        path_segments = set(_RULE_TYPE_TO_PATH.values())
        for seg in path_segments:
            assert seg in _OVERRIDE_FIELDS_BY_TYPE, f"Missing override fields for '{seg}'"

    def test_common_fields_are_subset_of_all_types(self) -> None:
        for rule_type, fields in _OVERRIDE_FIELDS_BY_TYPE.items():
            assert _COMMON_OVERRIDE_FIELDS <= fields, (
                f"Common fields missing from {rule_type}: "
                f"{_COMMON_OVERRIDE_FIELDS - fields}"
            )

    @pytest.mark.parametrize("field", [
        "expression", "matchExpression", "triggerExpression",
        "filterExpression", "expressionsAndLimits", "aggregationFunctions",
    ])
    def test_core_logic_fields_not_overridable(self, field: str) -> None:
        for rule_type, fields in _OVERRIDE_FIELDS_BY_TYPE.items():
            assert field not in fields, (
                f"'{field}' should not be overridable on {rule_type} rules"
            )

    def test_templated_has_scoreMapping(self) -> None:
        assert "scoreMapping" in _OVERRIDE_FIELDS_BY_TYPE["templated"]

    def test_outlier_has_deviationThreshold(self) -> None:
        assert "deviationThreshold" in _OVERRIDE_FIELDS_BY_TYPE["outlier"]

    def test_threshold_has_limit_and_score(self) -> None:
        fields = _OVERRIDE_FIELDS_BY_TYPE["threshold"]
        assert "limit" in fields
        assert "score" in fields


class TestBuiltinRuleError:
    """PUT /sec/v1/rules/{type}/{id} refuses ruleSource="sumo" with a bare 400
    (api_gotchas § Built-In CSE Rules); update_rule refuses first."""

    def test_builtin_is_refused_with_guidance(self) -> None:
        msg = _builtin_rule_error(
            {"ruleSource": "sumo", "name": "Azure AD Auth Method Changed"}, "MATCH-S00838",
        )
        assert msg is not None
        assert "MATCH-S00838" in msg
        assert "override_rule" in msg
        assert "toggle_rule_enabled" in msg

    def test_builtin_source_is_case_insensitive(self) -> None:
        assert _builtin_rule_error({"ruleSource": "Sumo"}, "MATCH-S00001") is not None

    def test_user_rule_passes(self) -> None:
        assert _builtin_rule_error({"ruleSource": "user", "name": "x"}, "MATCH-U00011") is None

    def test_missing_source_passes(self) -> None:
        assert _builtin_rule_error({"name": "x"}, "MATCH-U00011") is None
