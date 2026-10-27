"""update_source processing-rule (filters) validation.

The Collector API's own validation of the filters array is inconsistent
(names >32 chars fail with an opaque error; structurally wrong rules can be
accepted and silently no-op), so update_source validates client-side before
any request is made — same rationale as test_collectors_filter.py.
"""

from __future__ import annotations

import json

import pytest

from sumologic_mcp.tools.collectors import _masked_secret_paths, _parse_processing_rules


def _rule(**overrides) -> dict:
    base = {
        "name": "drop-c2c-self-reads",
        "filterType": "Exclude",
        "regexp": '.*"user_agent":"Sumo Logic C2C.*',
    }
    base.update(overrides)
    return base


class TestParseProcessingRules:
    def test_valid_exclude_rule_passes_through(self) -> None:
        rules = _parse_processing_rules(json.dumps([_rule()]))
        assert rules == [_rule()]

    def test_clear_returns_empty_list(self) -> None:
        assert _parse_processing_rules("CLEAR") == []
        assert _parse_processing_rules(" clear ") == []

    def test_filter_type_is_case_normalized(self) -> None:
        rules = _parse_processing_rules(json.dumps([_rule(filterType="exclude")]))
        assert rules[0]["filterType"] == "Exclude"

    def test_mask_rule_requires_and_keeps_mask(self) -> None:
        rules = _parse_processing_rules(
            json.dumps([_rule(filterType="Mask", mask="####")])
        )
        assert rules[0]["mask"] == "####"

    @pytest.mark.parametrize(
        "raw, fragment",
        [
            ("not json", "Invalid JSON"),
            ('{"name": "x"}', "JSON array"),
            ('["str"]', "not an object"),
            (json.dumps([_rule(name="")]), "name is required"),
            (json.dumps([_rule(name="x" * 33)]), "longer than 32"),
            (json.dumps([_rule(filterType="Bogus")]), "filterType must be one of"),
            (json.dumps([_rule(regexp="")]), "regexp is required"),
            (json.dumps([_rule(filterType="Mask")]), "mask is required"),
            (json.dumps([_rule(mask="####")]), "only valid on Mask"),
            (json.dumps([_rule(extra="key")]), "unknown key"),
        ],
    )
    def test_structural_problems_raise(self, raw: str, fragment: str) -> None:
        with pytest.raises(ValueError, match=fragment):
            _parse_processing_rules(raw)

    # The collector runs filter regexes under RE2; the API stores non-RE2
    # patterns without error and they silently never match (2026-07-29).
    @pytest.mark.parametrize(
        "regexp, fragment",
        [
            (r'(?is)(?=.*"EventID":"4769").*', "lookahead"),
            (r".*(?!skip).*", "negative lookahead"),
            (r"(?<=foo)bar.*", "lookbehind"),
            (r"(?<!foo)bar.*", "negative lookbehind"),
            (r".*(?>atomic).*", "atomic group"),
            (r".*(a)\1.*", r"backreference '\\1'"),
            (r"(?P<w>a)(?P=w).*", "named backreference"),
            (r".*(?(1)a|b).*", "conditional"),
        ],
    )
    def test_re2_incompatible_regexp_rejected(
        self, regexp: str, fragment: str
    ) -> None:
        with pytest.raises(ValueError, match=fragment):
            _parse_processing_rules(json.dumps([_rule(regexp=regexp)]))

    @pytest.mark.parametrize(
        "regexp",
        [
            r'(?is).*"EventData\.ServiceName":"svc".*"EventID":"4769".*',
            r"(?s).*multi(?s).*",  # docs' own multiline idiom
            r"(?i)case-insensitive.*",
            r"(?:non|capturing).*",
            r"(?P<name>grouped).*",  # RE2-style named group is fine
            r".*escaped \(?= literal.*",  # escaped paren, not a lookahead
            r".*\\1.*",  # escaped backslash + digit, not a backreference
        ],
    )
    def test_re2_compatible_regexp_accepted(self, regexp: str) -> None:
        rules = _parse_processing_rules(json.dumps([_rule(regexp=regexp)]))
        assert rules[0]["regexp"] == regexp


async def test_invalid_filters_rejected_before_network() -> None:
    from sumologic_mcp.server import mcp

    # Target binding resolves locally before argument validation; the invalid
    # filter must still be rejected before any request or approval card.
    result = await mcp.call_tool(
        "update_source",
        {
            "instance": "acme",
            "collector_id": 1,
            "source_id": 2,
            "filters": '[{"name": "x", "filterType": "Bogus", "regexp": ".*"}]',
        },
    )
    data = json.loads(result[1]["result"])
    assert data["status"] == "error"
    assert "filterType" in data["message"]


class TestMaskedSecretPaths:
    """GET on a Universal/C2C source masks secrets as asterisks; a PUT that
    echoes the mask overwrites the real secret. update_source refuses when
    the fetched config still carries one."""

    def test_installed_source_config_is_clean(self) -> None:
        assert _masked_secret_paths({"pathExpression": "/var/log/*.log"}, "config") == []
        assert _masked_secret_paths(None, "config") == []

    def test_masked_values_are_located(self) -> None:
        config = {
            "name": "okta-c2c",
            "domain": "example.okta.com",
            "api_token": "********",
            "nested": {"access_policy_key": "****", "fine": "**"},
            "items": [{"secret": "*****"}],
        }
        assert _masked_secret_paths(config, "config") == [
            "config.api_token",
            "config.nested.access_policy_key",
            "config.items[0].secret",
        ]

    def test_short_or_mixed_asterisks_are_not_masks(self) -> None:
        assert _masked_secret_paths({"glob": "*", "pat": "*.log", "x": "***"}, "c") == []

