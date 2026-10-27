"""Unit tests for the response cache and store_and_profile helper."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path

import pytest
from unittest import mock

from sumologic_mcp.cache import (
    CACHE_FILE_ENV,
    MAX_PROJECTED_RESPONSE_BYTES,
    ResponseCache,
    store_and_profile,
)
from sumologic_mcp.tools.cache_tools import _oversize_error, _parse_fields


@pytest.fixture(autouse=True)
def _isolated_mirror_dir(tmp_path, monkeypatch):
    """Point the on-disk mirror at a per-test dir so tests never touch the
    real OS temp dir (and never see files from a live server)."""
    monkeypatch.setenv(CACHE_FILE_ENV, str(tmp_path))
    return tmp_path / "sumologic-mcp-cache"


@pytest.fixture
def fresh_cache(monkeypatch) -> ResponseCache:
    """Swap the module-level singleton for a fresh cache per test.

    `store_and_profile` reads the module-level `cache` binding, so we patch
    that attribute (not re-import) to ensure isolation.
    """
    new_cache = ResponseCache()
    monkeypatch.setattr("sumologic_mcp.cache.cache", new_cache)
    return new_cache


class TestResponseCache:
    def test_store_returns_unique_ids(self) -> None:
        c = ResponseCache()
        id1 = c.store([{"x": 1}], source_label="test")
        id2 = c.store([{"x": 2}], source_label="test")
        assert id1 != id2

    def test_source_label_prefixes_id(self) -> None:
        c = ResponseCache()
        cid = c.store([], source_label="insights:acme")
        # Colons in labels are normalized so IDs are filesystem/log safe.
        assert cid.startswith("insights_acme_")

    def test_profile_includes_schema_and_sample(self) -> None:
        c = ResponseCache()
        cid = c.store([{"id": "a", "name": "alpha"}, {"id": "b", "name": "beta"}], source_label="t")
        profile = c.profile(cid)
        assert profile["item_count"] == 2
        assert profile["cache_id"] == cid
        field_names = {f["field"] for f in profile["schema"]}
        assert field_names == {"id", "name"}

    def test_profile_on_empty_list(self) -> None:
        c = ResponseCache()
        cid = c.store([], source_label="t")
        profile = c.profile(cid)
        assert profile["item_count"] == 0
        assert profile["schema"] == []
        assert profile["sample"] == {}

    def test_truncated_flag_surfaces_warning(self) -> None:
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="t", truncated=True)
        profile = c.profile(cid)
        assert profile["truncated"] is True
        assert "warning" in profile

    def test_query_projects_fields(self) -> None:
        c = ResponseCache()
        cid = c.store([{"id": "a", "name": "alpha", "extra": 1}], source_label="t")
        result = c.query(cid, fields=["id", "name"])
        assert result["items"] == [{"id": "a", "name": "alpha"}]

    def test_query_filter_exact_match(self) -> None:
        c = ResponseCache()
        cid = c.store([{"status": "new"}, {"status": "closed"}], source_label="t")
        result = c.query(cid, filter_dict={"status": "new"})
        assert result["total_matched"] == 1
        assert result["items"] == [{"status": "new"}]

    def test_query_filter_contains(self) -> None:
        c = ResponseCache()
        cid = c.store(
            [{"name": "corporate_egress_ips"}, {"name": "lab_ips"}],
            source_label="t",
        )
        result = c.query(cid, filter_dict={"name": {"contains": "egress"}})
        assert result["total_matched"] == 1

    def test_query_pagination(self) -> None:
        c = ResponseCache()
        items = [{"i": n} for n in range(10)]
        cid = c.store(items, source_label="t")
        page = c.query(cid, limit=3, offset=6)
        assert [it["i"] for it in page["items"]] == [6, 7, 8]
        assert page["has_more"] is True

    def test_expired_entry_raises_keyerror(self) -> None:
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="t", ttl=0)
        # ttl=0 makes the entry expire immediately (time.time() strictly greater).
        import time
        time.sleep(0.001)
        with pytest.raises(KeyError):
            c.profile(cid)

    def test_missing_entry_raises_keyerror(self) -> None:
        c = ResponseCache()
        with pytest.raises(KeyError):
            c.profile("nonexistent_id")

    def test_store_copies_items_to_prevent_mutation(self) -> None:
        c = ResponseCache()
        items = [{"x": 1}]
        cid = c.store(items, source_label="t")
        items.append({"x": 2})  # caller mutates original list after caching
        assert c.query(cid)["total_matched"] == 1


class TestFileMirror:
    """On-disk JSON mirrors of cache entries (for CLI aggregation via jq/python).

    Design: the server writes mirrors but never deletes them — the OS temp
    dir owns cleanup. That is what lets a mirror outlive the in-memory TTL.
    """

    def test_mirror_written_and_parses(self, _isolated_mirror_dir: Path) -> None:
        c = ResponseCache()
        items = [{"id": "a", "n": 1}, {"id": "b", "n": 2}]
        cid = c.store(items, source_label="rules:acme")
        path = Path(c.profile(cid)["file"])
        assert path.parent == _isolated_mirror_dir
        assert json.loads(path.read_text()) == items

    def test_mirror_permissions(self, _isolated_mirror_dir: Path) -> None:
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="t")
        path = Path(c.profile(cid)["file"])
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700

    def test_no_leftover_tmp_file(self, _isolated_mirror_dir: Path) -> None:
        c = ResponseCache()
        c.store([{"x": 1}], source_label="t")
        assert list(_isolated_mirror_dir.glob("*.tmp")) == []

    def test_profile_includes_usage_hint(self) -> None:
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="t")
        profile = c.profile(cid)
        assert "query_cached" in profile["file_usage"]
        assert "file_warning" not in profile

    def test_query_and_list_include_path(self) -> None:
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="t")
        expected = c.profile(cid)["file"]
        assert c.query(cid)["file"] == expected
        assert c.list_caches()[0]["file"] == expected

    def test_file_survives_expiry(self, _isolated_mirror_dir: Path) -> None:
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="t", ttl=0)
        path = _isolated_mirror_dir / f"{cid}.json"
        assert path.exists()
        import time

        time.sleep(0.001)
        with pytest.raises(KeyError):
            c.profile(cid)
        assert path.exists()  # server never deletes mirrors; the OS does

    def test_filename_sanitized(self, _isolated_mirror_dir: Path) -> None:
        # A label with a path separator must not become a subdirectory write.
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="signals:acme/prod")
        path = Path(c.profile(cid)["file"])
        assert path.parent == _isolated_mirror_dir
        assert "/" not in path.name
        assert json.loads(path.read_text()) == [{"x": 1}]

    def test_write_failure_warns_not_fails(self, tmp_path, monkeypatch) -> None:
        # Point the mirror root at a regular file so mkdir fails: the store
        # must still succeed in memory, and the profile must say why there
        # is no file — never a silent omission.
        blocker = tmp_path / "blocker"
        blocker.write_text("")
        monkeypatch.setenv(CACHE_FILE_ENV, str(blocker))
        c = ResponseCache()
        cid = c.store([{"x": 1}], source_label="t")
        profile = c.profile(cid)
        assert "file" not in profile
        assert "could not be written" in profile["file_warning"]
        assert c.query(cid)["items"] == [{"x": 1}]
        assert "file" not in c.query(cid)


class TestFilterGrammar:
    """Filter operators beyond exact equality (docs/decisions.md).

    Before this grammar existed, an unknown operator dict was silently
    skipped — the filter matched EVERYTHING — and a dunder key was treated
    as a literal (never-resolving) field name — the filter matched NOTHING.
    Both are now either supported or a hard ValueError.
    """

    def _mappings_cache(self, c: ResponseCache) -> str:
        return c.store(
            [
                {"id": "1", "name": "AppLocker Blocked Events", "enabled": True},
                {"id": "2", "name": "Windows Defender AV", "enabled": False},
                {"id": "3", "name": "Windows Security Events", "enabled": True},
                {"id": "4", "name": "1Password Item Audit Actions", "enabled": True},
            ],
            source_label="t",
        )

    def test_icontains_dict_form(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name": {"icontains": "windows"}})
        assert result["total_matched"] == 2

    def test_icontains_dunder_form(self) -> None:
        # The exact shape from the live repro that silently matched 0.
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name__icontains": "windows"})
        assert result["total_matched"] == 2
        assert "warning" not in result

    def test_contains_dunder_form(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name__contains": "applocker"})
        assert result["total_matched"] == 1

    def test_regex_dict_form(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name": {"regex": "^(AppLocker|1Password)"}})
        assert result["total_matched"] == 2

    def test_regex_is_case_sensitive_with_inline_flag_optout(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        assert c.query(cid, filter_dict={"name": {"regex": "windows"}})["total_matched"] == 0
        assert c.query(cid, filter_dict={"name": {"regex": "(?i)windows"}})["total_matched"] == 2

    def test_regex_dunder_form(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name__regex": r"^\dPassword"})
        assert result["total_matched"] == 1

    def test_unknown_operator_raises(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        with pytest.raises(ValueError, match="Unknown filter operator 'startswith'"):
            c.query(cid, filter_dict={"name": {"startswith": "Windows"}})

    def test_unknown_dunder_suffix_is_a_field_name_not_an_operator(self) -> None:
        # a__b with an unrecognized suffix stays a literal path — it resolves
        # nowhere here, matches 0, and the key warning names it.
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name__startswith": "Windows"})
        assert result["total_matched"] == 0
        assert "'name__startswith' resolved on none" in result["warning"]

    def test_list_value_raises(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        with pytest.raises(ValueError, match="is a list"):
            c.query(cid, filter_dict={"name": ["a", "b"]})

    def test_invalid_regex_raises(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        with pytest.raises(ValueError, match="Invalid regex"):
            c.query(cid, filter_dict={"name": {"regex": "("}})

    def test_non_string_operand_raises(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        with pytest.raises(ValueError, match="must be a string"):
            c.query(cid, filter_dict={"name": {"contains": 5}})

    def test_dunder_key_with_dict_criteria_raises(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        with pytest.raises(ValueError, match="combines a dunder operator"):
            c.query(cid, filter_dict={"name__icontains": {"contains": "x"}})

    def test_empty_criteria_dict_raises(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        with pytest.raises(ValueError, match="Empty criteria dict"):
            c.query(cid, filter_dict={"name": {}})

    def test_wildcard_equality_zero_match_warns(self) -> None:
        # The live repro: {"name": "*Windows*"} silently returned 0.
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name": "*Windows*"})
        assert result["total_matched"] == 0
        assert "wildcards are NOT expanded" in result["warning"]

    def test_wildcard_equality_with_matches_does_not_warn(self) -> None:
        c = ResponseCache()
        cid = c.store([{"name": "*Windows*"}], source_label="t")
        result = c.query(cid, filter_dict={"name": "*Windows*"})
        assert result["total_matched"] == 1
        assert "warning" not in result

    def test_unresolvable_filter_key_warns(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"nmae": "AppLocker Blocked Events"})
        assert result["total_matched"] == 0
        assert "'nmae' resolved on none of the 4 items" in result["warning"]

    def test_resolvable_key_no_warning(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name": {"icontains": "zzz-no-match"}})
        assert result["total_matched"] == 0
        assert "warning" not in result

    def test_key_warning_counts_survive_earlier_predicate_miss(self) -> None:
        # A predicate after a failing one must still be resolution-counted,
        # or it would be falsely reported as a bad field name.
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(
            cid, filter_dict={"name": {"icontains": "zzz-no-match"}, "enabled": True}
        )
        assert result["total_matched"] == 0
        assert "warning" not in result

    def test_multiple_operators_and_within_field(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(
            cid, filter_dict={"name": {"icontains": "windows", "regex": "Defender"}}
        )
        assert result["total_matched"] == 1

    def test_exact_equality_unchanged(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"name": "1Password Item Audit Actions"})
        assert result["total_matched"] == 1

    def test_nested_object_equality_unchanged(self) -> None:
        c = ResponseCache()
        cid = c.store(
            [{"status": {"name": "closed"}}, {"status": {"name": "new"}}],
            source_label="t",
        )
        result = c.query(cid, filter_dict={"status": "closed"})
        assert result["total_matched"] == 1

    def test_boolean_equality_unchanged(self) -> None:
        c = ResponseCache()
        cid = self._mappings_cache(c)
        result = c.query(cid, filter_dict={"enabled": False})
        assert result["total_matched"] == 1


class TestStoreAndProfile:
    def test_returns_serialized_profile_json(self, fresh_cache: ResponseCache) -> None:
        out = store_and_profile([{"id": "a"}], source_label="t")
        parsed = json.loads(out)
        assert parsed["item_count"] == 1
        assert "cache_id" in parsed

    def test_extra_fields_merged_into_profile(self, fresh_cache: ResponseCache) -> None:
        out = store_and_profile(
            [{"id": "a"}],
            source_label="t",
            extra={"summary": {"total": 1, "online": 1}},
        )
        parsed = json.loads(out)
        assert parsed["summary"] == {"total": 1, "online": 1}

    def test_truncated_flag_propagates(self, fresh_cache: ResponseCache) -> None:
        out = store_and_profile([{"x": 1}], source_label="t", truncated=True)
        parsed = json.loads(out)
        assert parsed["truncated"] is True

    def test_extra_none_is_accepted(self, fresh_cache: ResponseCache) -> None:
        out = store_and_profile([{"x": 1}], source_label="t")
        parsed = json.loads(out)
        # no key should have been injected
        assert "summary" not in parsed
        assert "time_filter" not in parsed

    def test_stores_under_provided_label(self, fresh_cache: ResponseCache) -> None:
        store_and_profile([{"x": 1}], source_label="signals:acme")
        labels = {e["source"] for e in fresh_cache.list_caches()}
        assert "signals:acme" in labels


class TestOversizeGuard:
    def test_under_cap_returns_none(self) -> None:
        payload = {"items": [{"x": "a"} for _ in range(10)]}
        assert _oversize_error(payload, item_count=10, offset=0) is None

    def test_over_cap_returns_error_with_paging_guidance(self) -> None:
        heavy = "x" * 10_000  # 10 KB string per item
        items = [{"data": heavy} for _ in range(700)]  # ~7 MB total, over the 5 MB cap
        payload = {"items": items}
        out = _oversize_error(payload, item_count=len(items), offset=0)
        assert out is not None
        envelope = json.loads(out)
        assert envelope["status"] == "error"
        assert envelope["max_response_bytes"] == MAX_PROJECTED_RESPONSE_BYTES
        assert envelope["projected_size_bytes"] > MAX_PROJECTED_RESPONSE_BYTES
        assert envelope["recommended_limit"] < len(items)
        # Recommended limit must fit under the cap with the same avg.
        avg = envelope["avg_bytes_per_item"]
        assert envelope["recommended_limit"] * avg < MAX_PROJECTED_RESPONSE_BYTES

    def test_over_cap_with_no_items_returns_generic_error(self) -> None:
        # Pathological: envelope is over the cap but reports zero items.
        # Should still produce an error envelope without dividing by zero.
        payload = {"blob": "x" * (MAX_PROJECTED_RESPONSE_BYTES + 100)}
        out = _oversize_error(payload, item_count=0, offset=0)
        assert out is not None
        envelope = json.loads(out)
        assert envelope["status"] == "error"
        assert "no items" in envelope["message"]


class TestDottedFieldPaths:
    """Dotted paths in query() fields/filters (docs/decisions.md)."""

    def test_dotted_path_projection(self) -> None:
        c = ResponseCache()
        cid = c.store(
            [{"id": "a", "entity": {"value": "alice", "entityType": "_username"}}],
            source_label="t",
        )
        res = c.query(cid, fields=["id", "entity.value"])
        assert res["items"] == [{"id": "a", "entity.value": "alice"}]
        assert "warning" not in res

    def test_list_index_path(self) -> None:
        c = ResponseCache()
        cid = c.store([{"allRecords": [{"id": "r0"}, {"id": "r1"}]}], source_label="t")
        res = c.query(cid, fields=["allRecords.0.id"])
        assert res["items"] == [{"allRecords.0.id": "r0"}]

    def test_exact_key_with_dot_wins_over_traversal(self) -> None:
        c = ResponseCache()
        cid = c.store(
            [{"entity.value": "literal", "entity": {"value": "nested"}}],
            source_label="t",
        )
        res = c.query(cid, fields=["entity.value"])
        assert res["items"] == [{"entity.value": "literal"}]

    def test_unmatched_field_warns(self) -> None:
        c = ResponseCache()
        cid = c.store([{"id": "a"}], source_label="t")
        res = c.query(cid, fields=["id", "entity.bogus"])
        assert res["items"] == [{"id": "a"}]
        assert "entity.bogus" in res["warning"]

    def test_partial_presence_does_not_warn(self) -> None:
        # A field present on only some items is legitimate (schema profiles
        # report presence rates) — no warning.
        c = ResponseCache()
        cid = c.store(
            [{"id": "a", "entity": {"value": "x"}}, {"id": "b"}],
            source_label="t",
        )
        res = c.query(cid, fields=["entity.value"])
        assert res["items"] == [{"entity.value": "x"}, {}]
        assert "warning" not in res

    def test_dotted_filter_key(self) -> None:
        c = ResponseCache()
        cid = c.store(
            [
                {"id": "a", "entity": {"value": "alice"}},
                {"id": "b", "entity": {"value": "bob"}},
            ],
            source_label="t",
        )
        res = c.query(cid, fields=["id"], filter_dict={"entity.value": "alice"})
        assert [i["id"] for i in res["items"]] == ["a"]

    def test_no_returned_items_no_field_warning(self) -> None:
        # With zero returned items every field is trivially unmatched —
        # warning would be noise.
        c = ResponseCache()
        cid = c.store([{"id": "a"}], source_label="t")
        res = c.query(cid, fields=["bogus"], filter_dict={"id": "zzz"})
        assert res["items"] == []
        assert "warning" not in res


class TestParseFields:
    """query_cached's `fields` arg — JSON-array strings must parse, not
    comma-split into quote/bracket junk that matches nothing
    (docs/decisions.md)."""

    def test_comma_separated(self) -> None:
        assert _parse_fields("id, name ,entity.value") == ["id", "name", "entity.value"]

    def test_json_array(self) -> None:
        assert _parse_fields('["id", "name"]') == ["id", "name"]
        assert _parse_fields('["entity.value"]') == ["entity.value"]

    def test_empty_forms(self) -> None:
        assert _parse_fields("") is None
        assert _parse_fields("  ") is None
        assert _parse_fields("[]") is None

    def test_malformed_json_rejected(self) -> None:
        with pytest.raises(ValueError, match="does not parse"):
            _parse_fields('["id", "name"')

    def test_json_non_string_items_rejected(self) -> None:
        with pytest.raises(ValueError, match="array of strings"):
            _parse_fields("[1, 2]")

    def test_quote_junk_rejected(self) -> None:
        # The exact failure shape: half-JSON that doesn't start with "[" used
        # to comma-split into '"id"' / '"name"' and silently match nothing.
        with pytest.raises(ValueError, match="quotes/brackets"):
            _parse_fields('"id","name"')


class TestCacheEnforcement2026_08_27:
    """Regression tests for the 2026-08-27 review finding (ported from
    qualys-mcp): entries over MAX_CACHE_BYTES were stored anyway, and
    negative offset/limit sliced from the end — valid-looking wrong rows."""

    def test_oversized_entry_refused_with_mirror_pointer(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv(CACHE_FILE_ENV, str(tmp_path))
        c = ResponseCache()
        with mock.patch("sumologic_mcp.cache.MAX_CACHE_BYTES", 64):
            with pytest.raises(ValueError, match="refusing to hold it in memory"):
                c.store([{"k": "x" * 200}], source_label="big:test")

    def test_negative_pagination_rejected(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setenv(CACHE_FILE_ENV, str(tmp_path))
        c = ResponseCache()
        cache_id = c.store([{"n": i} for i in range(10)], source_label="rows:test")
        with pytest.raises(ValueError, match="offset must be >= 0"):
            c.query(cache_id, offset=-5)
        with pytest.raises(ValueError, match="offset must be >= 0"):
            c.query(cache_id, limit=-1)
        assert c.query(cache_id, offset=0, limit=1)["returned_count"] == 1


class TestSearchResultResponse:
    """search_result_response is the one place the inline-vs-cache decision
    for run_search_job results lives."""

    @pytest.fixture
    def fresh_cache(self, monkeypatch):
        from sumologic_mcp.cache import ResponseCache
        new_cache = ResponseCache()
        monkeypatch.setattr("sumologic_mcp.cache.cache", new_cache)
        return new_cache

    def test_error_envelope_passes_through(self, fresh_cache) -> None:
        from sumologic_mcp.cache import search_result_response
        err = {"status": "error", "message": "rejected", "query": "q"}
        assert json.loads(search_result_response(err, source_label="x:a")) == err

    def test_small_result_inline(self, fresh_cache) -> None:
        from sumologic_mcp.cache import search_result_response
        result = {"status": "complete", "results": [{"a": 1}], "query": "q"}
        assert json.loads(search_result_response(result, source_label="x:a")) == result
        assert fresh_cache._store == {}

    def test_large_result_cached_with_metadata_and_warning(self, fresh_cache) -> None:
        from sumologic_mcp.cache import search_result_response, CACHE_THRESHOLD_BYTES
        rows = [{"k": "v" * 40, "n": i} for i in range(1500)]
        result = {
            "status": "timeout", "query": "q", "time_range": {"from": "a", "to": "b"},
            "message_count": 1500, "record_count": 0, "total_results": 1500,
            "returned_count": 1500, "truncated": False, "elapsed_seconds": 1.0,
            "scanned_bytes": 9, "results": rows, "warning": "PARTIAL",
        }
        out = json.loads(search_result_response(result, source_label="x:a", ttl=1234))
        assert out["cached"] is True
        assert "results" not in out
        assert out["warning"] == "PARTIAL"
        assert out["status"] == "timeout" and out["message_count"] == 1500
        assert out["cache_id"].startswith("x_a_")
        assert out["expires_in_seconds"] > 600  # ttl honoured
        assert len(json.dumps(out, indent=2)) < CACHE_THRESHOLD_BYTES
        assert fresh_cache._store[out["cache_id"]].items == rows

    def test_exceeds_inline_budget_measures_emitted_form(self) -> None:
        """Compact size under the cap but indented size over it must count as
        over — that gap is exactly how an 80KB response slipped inline."""
        from sumologic_mcp.cache import exceeds_inline_budget, CACHE_THRESHOLD_BYTES
        rows = [{f"k{j}": j for j in range(12)} for _ in range(420)]
        assert len(json.dumps(rows)) < CACHE_THRESHOLD_BYTES
        assert len(json.dumps(rows, indent=2)) > CACHE_THRESHOLD_BYTES
        assert exceeds_inline_budget(rows)
        assert not exceeds_inline_budget(rows[:10])


# ── Mirror retention (2026-08-28 review port) ───────────────────────────


class TestMirrorRetention:
    def test_age_sweep_removes_only_expired_files(self) -> None:
        from sumologic_mcp import cache as cache_mod

        d = cache_mod.cache_file_dir()
        old = d / "old.json"
        old.write_text("x" * 10)
        os.utime(old, (time.time() - 90_000,) * 2)  # > 24h
        recent = d / "recent.json"
        recent.write_text("y" * 10)
        os.utime(recent, (time.time() - 3_600,) * 2)

        removed = cache_mod.sweep_mirrors()

        assert removed == 1
        assert not old.exists() and recent.exists()

    def test_size_cap_evicts_oldest_but_never_young_files(self, monkeypatch) -> None:
        monkeypatch.setenv("SUMO_MCP_CACHE_MIRROR_MAX_BYTES", "25")
        from sumologic_mcp import cache as cache_mod

        d = cache_mod.cache_file_dir()
        oldest = d / "a.json"
        oldest.write_text("x" * 20)
        os.utime(oldest, (time.time() - 7_200,) * 2)
        newer = d / "b.json"
        newer.write_text("y" * 20)
        os.utime(newer, (time.time() - 3_600,) * 2)
        young = d / "c.json"  # age 0 — may back a live cache entry
        young.write_text("z" * 20)

        cache_mod.sweep_mirrors()

        assert not oldest.exists() and not newer.exists()
        assert young.exists()

    def test_tiny_configured_ttl_cannot_break_live_entries(self, monkeypatch) -> None:
        monkeypatch.setenv("SUMO_MCP_CACHE_MIRROR_TTL_SECONDS", "1")
        from sumologic_mcp import cache as cache_mod

        d = cache_mod.cache_file_dir()
        live = d / "live.json"
        live.write_text("x")
        os.utime(live, (time.time() - 60,) * 2)  # 1 min old, within cache TTL

        cache_mod.sweep_mirrors()

        assert live.exists()  # configured TTL is clamped to the in-memory TTL

    def test_size_cap_never_evicts_files_an_async_result_may_still_reference(self, monkeypatch) -> None:
        """Background-search results live 30 min in the cache (longer than
        DEFAULT_TTL); the sweep used to protect only 10 min, so under disk
        pressure a cache_id an agent was about to collect could lose its
        mirror. The sweep now honours MAX_LIVE_TTL."""
        monkeypatch.setenv("SUMO_MCP_CACHE_MIRROR_MAX_BYTES", "25")
        from sumologic_mcp import cache as cache_mod

        d = cache_mod.cache_file_dir()
        async_result = d / "async_search_x.json"  # 20 min old: inside a 30-min TTL
        async_result.write_text("x" * 20)
        os.utime(async_result, (time.time() - 1_200,) * 2)
        expired = d / "old.json"  # 31 min old: no entry can still reference it
        expired.write_text("y" * 20)
        os.utime(expired, (time.time() - 1_860,) * 2)

        cache_mod.sweep_mirrors()

        assert not expired.exists()
        assert async_result.exists()

    def test_configured_ttl_is_clamped_to_the_longest_live_ttl(self, monkeypatch) -> None:
        monkeypatch.setenv("SUMO_MCP_CACHE_MIRROR_TTL_SECONDS", "700")
        from sumologic_mcp import cache as cache_mod

        d = cache_mod.cache_file_dir()
        live = d / "live.json"
        live.write_text("x")
        os.utime(live, (time.time() - 1_500,) * 2)  # 25 min: past 700s, inside MAX_LIVE_TTL

        cache_mod.sweep_mirrors()

        assert live.exists()

    def test_store_refuses_a_ttl_the_sweep_would_not_honour(self) -> None:
        from sumologic_mcp.cache import ResponseCache, MAX_LIVE_TTL
        from sumologic_mcp.search_jobs import ASYNC_RESULT_TTL

        assert ASYNC_RESULT_TTL == MAX_LIVE_TTL
        c = ResponseCache()
        with pytest.raises(ValueError, match="MAX_LIVE_TTL"):
            c.store([{"a": 1}], source_label="t", ttl=MAX_LIVE_TTL + 1)

    def test_store_triggers_the_sweep(self, monkeypatch) -> None:
        from sumologic_mcp import cache as cache_mod
        from sumologic_mcp.cache import ResponseCache, cache_file_dir

        monkeypatch.setattr(cache_mod, "_last_sweep", 0.0)  # outside the throttle window
        d = cache_file_dir()
        stale = d / "stale.json"
        stale.write_text("x")
        os.utime(stale, (time.time() - 90_000,) * 2)

        c = ResponseCache()
        cid = c.store([{"a": 1}], source_label="t")

        assert not stale.exists()
        assert c.profile(cid)["file"]  # the fresh mirror itself survived

    def test_result_over_mirror_budget_is_not_written_to_disk(self, monkeypatch) -> None:
        monkeypatch.setenv("SUMO_MCP_CACHE_MIRROR_MAX_BYTES", "10")
        from sumologic_mcp.cache import ResponseCache, cache_file_dir

        c = ResponseCache()
        cid = c.store([{"a": "x" * 100}], source_label="t")
        prof = c.profile(cid)

        assert "file" not in prof
        assert "mirror" in prof["file_warning"]
        assert not list(cache_file_dir().glob("*.json"))


class TestStoreSweepThrottle:
    def test_store_sweeps_at_most_once_per_interval(self, monkeypatch) -> None:
        from sumologic_mcp import cache as cache_mod

        sweep = mock.MagicMock(return_value=0)
        monkeypatch.setattr(cache_mod, "sweep_mirrors", sweep)
        monkeypatch.setattr(cache_mod, "_last_sweep", 0.0)
        now = {"t": 1000.0}
        monkeypatch.setattr(cache_mod.time, "monotonic", lambda: now["t"])

        c = ResponseCache()
        c.store([{"a": 1}], source_label="t")
        # The real sweep stamps _last_sweep itself; the mock does not.
        monkeypatch.setattr(cache_mod, "_last_sweep", now["t"])
        c.store([{"a": 2}], source_label="t")
        assert sweep.call_count == 1  # second store inside the window

        now["t"] += cache_mod.SWEEP_MIN_INTERVAL_SECONDS
        c.store([{"a": 3}], source_label="t")
        assert sweep.call_count == 2

    def test_explicit_sweep_is_never_throttled_and_stamps_the_window(self, monkeypatch) -> None:
        from sumologic_mcp import cache as cache_mod

        monkeypatch.setattr(cache_mod, "_last_sweep", 0.0)
        cache_mod.sweep_mirrors()
        first = cache_mod._last_sweep
        assert first > 0
        cache_mod.sweep_mirrors()
        assert cache_mod._last_sweep >= first
