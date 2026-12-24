"""create_dashboard v2 payload helpers (docs/decisions.md).

The v2 API requires a dashboard-level timeRange (the old tool omitted it, so
every call 400'd), and panel layout lives in a separate layout object keyed
by panel key — a panel with no layout structure silently doesn't render, so
key mismatches must be errors.
"""

from __future__ import annotations

import json

import pytest

from sumologic_mcp.tools.dashboards import _build_layout, _build_time_range, _layout_key_mismatch


def test_relative_literal_builds_bounded_range() -> None:
    assert _build_time_range("-24h") == {
        "type": "BeginBoundedTimeRange",
        "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": "-24h"},
    }


def test_all_relative_units_accepted() -> None:
    for literal in ("-30s", "-15m", "-24h", "-90d", "-2w"):
        assert _build_time_range(literal)["from"]["relativeTime"] == literal


def test_json_object_passes_through() -> None:
    obj = {
        "type": "BeginBoundedTimeRange",
        "from": {"type": "EpochTimeRangeBoundary", "epochMillis": 1767225600000},
    }
    assert _build_time_range(json.dumps(obj)) == obj


def test_missing_minus_rejected() -> None:
    with pytest.raises(ValueError, match="time_range"):
        _build_time_range("24h")


def test_malformed_json_rejected() -> None:
    with pytest.raises(ValueError, match="does not parse"):
        _build_time_range("{bad json")


def test_default_layout_stacks_panels_full_width() -> None:
    layout = _build_layout("", ["a", "b"])
    assert layout is not None and layout["layoutType"] == "Grid"
    structures = {s["key"]: json.loads(s["structure"]) for s in layout["layoutStructures"]}
    assert structures["a"] == {"height": 6, "width": 24, "x": 0, "y": 0}
    assert structures["b"] == {"height": 6, "width": 24, "x": 0, "y": 6}
    # structure must be stringified JSON, not a nested object
    assert all(isinstance(s["structure"], str) for s in layout["layoutStructures"])


def test_no_panels_no_layout() -> None:
    assert _build_layout("", []) is None


def test_object_structures_are_stringified() -> None:
    layout = _build_layout(
        json.dumps({
            "layoutType": "Grid",
            "layoutStructures": [
                {"key": "a", "structure": {"height": 3, "width": 12, "x": 0, "y": 0}},
            ],
        }),
        ["a"],
    )
    assert layout is not None
    structure = layout["layoutStructures"][0]["structure"]
    assert isinstance(structure, str)
    assert json.loads(structure) == {"height": 3, "width": 12, "x": 0, "y": 0}


def test_panel_without_structure_rejected() -> None:
    with pytest.raises(ValueError, match="key mismatch"):
        _build_layout(
            json.dumps({
                "layoutType": "Grid",
                "layoutStructures": [{"key": "a", "structure": "{}"}],
            }),
            ["a", "orphaned"],
        )


def test_structure_without_panel_rejected() -> None:
    with pytest.raises(ValueError, match="key mismatch"):
        _build_layout(
            json.dumps({
                "layoutType": "Grid",
                "layoutStructures": [
                    {"key": "a", "structure": "{}"},
                    {"key": "ghost", "structure": "{}"},
                ],
            }),
            ["a"],
        )


def test_malformed_layout_json_rejected() -> None:
    with pytest.raises(ValueError, match="layout does not parse"):
        _build_layout("{bad", ["a"])


# --- _normalize_boundary_blanks (docs/decisions.md) -----------------
# Legacy dashboards carry timeRange.to.relativeTime == "" — GET returns it,
# PUT/POST reject the same body with an opaque 500. to: null round-trips.

from sumologic_mcp.tools.dashboards import _normalize_boundary_blanks


def _blank_to() -> dict:
    return {
        "type": "BeginBoundedTimeRange",
        "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": "-15m"},
        "to": {"type": "RelativeTimeRangeBoundary", "relativeTime": ""},
    }


def test_blank_to_boundary_nulled_and_reported() -> None:
    body = {"timeRange": _blank_to()}
    assert _normalize_boundary_blanks(body) == ["timeRange"]
    assert body["timeRange"]["to"] is None
    assert body["timeRange"]["from"]["relativeTime"] == "-15m"


def test_null_to_untouched() -> None:
    tr = _blank_to()
    tr["to"] = None
    body = {"timeRange": tr}
    assert _normalize_boundary_blanks(body) == []
    assert body["timeRange"]["to"] is None


def test_real_relative_to_untouched() -> None:
    tr = _blank_to()
    tr["to"] = {"type": "RelativeTimeRangeBoundary", "relativeTime": "-15m"}
    body = {"timeRange": tr}
    assert _normalize_boundary_blanks(body) == []
    assert body["timeRange"]["to"]["relativeTime"] == "-15m"


def test_epoch_to_boundary_untouched() -> None:
    # Epoch boundaries have no relativeTime key at all — must not be nulled.
    tr = _blank_to()
    tr["to"] = {"type": "EpochTimeRangeBoundary", "epochMillis": 1767225600000}
    body = {"timeRange": tr}
    assert _normalize_boundary_blanks(body) == []
    assert body["timeRange"]["to"]["epochMillis"] == 1767225600000


def test_panel_level_time_range_normalized() -> None:
    body = {
        "timeRange": _blank_to(),
        "panels": [
            {"key": "a", "panelType": "SumoSearchPanel"},
            {"key": "b", "panelType": "SumoSearchPanel", "timeRange": _blank_to()},
        ],
    }
    assert _normalize_boundary_blanks(body) == ["timeRange", "panels[1].timeRange"]
    assert body["panels"][1]["timeRange"]["to"] is None


def test_missing_time_range_no_crash() -> None:
    assert _normalize_boundary_blanks({}) == []
    assert _normalize_boundary_blanks({"panels": None}) == []
    assert _normalize_boundary_blanks({"timeRange": "-24h"}) == []  # non-dict



# ── list_dashboards pagination ──────────────────────────────────────────────
# /v2/dashboards is token-paginated (limit + token; the spec has no offset).
# paginate_offset re-fetched page one until max_results once an org had more
# than 50 dashboards, returning 10 copies of the first 50 (2026-09-03 review).

async def test_list_dashboards_uses_token_pagination() -> None:
    from unittest.mock import AsyncMock, patch

    from sumologic_mcp.client import PaginatedResult
    from sumologic_mcp.server import mcp

    fn = mcp._tool_manager._tools["list_dashboards"].fn
    items = [{"id": f"d{i}", "title": f"Dash {i}"} for i in range(120)]
    with (
        patch(
            "sumologic_mcp.tools.dashboards.paginate_token", new_callable=AsyncMock,
        ) as pt,
        patch(
            "sumologic_mcp.tools.dashboards._get_library_dashboards", new_callable=AsyncMock,
        ) as lib,
    ):
        pt.return_value = PaginatedResult(items=items, truncated=False)
        lib.return_value = ([], [])
        out = json.loads(await fn(instance="acme"))

    assert pt.await_count == 1
    assert pt.await_args.args[:2] == ("acme", "/v2/dashboards")
    assert pt.await_args.kwargs["items_key"] == "dashboards"
    assert out["item_count"] == 120


# --- _layout_key_mismatch (shared by create and update) ---


def test_layout_key_mismatch_none_when_keys_match() -> None:
    layout = {"layoutStructures": [{"key": "a"}, {"key": "b"}]}
    assert _layout_key_mismatch(["a", "b"], layout) is None


def test_layout_key_mismatch_reports_orphan_panel() -> None:
    layout = {"layoutStructures": [{"key": "a"}]}
    msg = _layout_key_mismatch(["a", "b"], layout)
    assert msg is not None
    assert "['b']" in msg
    assert "silently don't render" in msg


def test_layout_key_mismatch_reports_dangling_structure() -> None:
    layout = {"layoutStructures": [{"key": "a"}, {"key": "zombie"}]}
    msg = _layout_key_mismatch(["a"], layout)
    assert msg is not None
    assert "['zombie']" in msg


def test_layout_key_mismatch_missing_layout_with_panels() -> None:
    assert _layout_key_mismatch(["a"], None) is not None


def test_layout_key_mismatch_no_panels_no_layout() -> None:
    assert _layout_key_mismatch([], None) is None


def test_layout_missing_key_and_extra_structure_return_diagnostic() -> None:
    # Sorting an orphan key alongside None used to raise TypeError.
    layout = {"layoutStructures": [{"key": "orphan"}, {}]}
    msg = _layout_key_mismatch(["a"], layout)
    assert msg and "layoutStructures[1].key" in msg


def test_invalid_layout_entry_is_identified_before_serialization() -> None:
    with pytest.raises(ValueError, match=r"layoutStructures\[0\].key"):
        _build_layout('{"layoutStructures":[null]}', ["a"])


async def test_folder_depth_warning_only_when_skipping_items() -> None:
    from sumologic_mcp.tools.dashboards import _walk_folder

    errors = []
    await _walk_folder("acme", [], [], errors, depth=4)
    assert not errors
    for _ in range(2):
        await _walk_folder("acme", [{"itemType": "Dashboard"}], [], errors, depth=4)
    assert len(errors) == 1
    assert "depth limit" in errors[0]
