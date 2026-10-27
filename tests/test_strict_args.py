"""Unknown tool arguments must be rejected, not silently dropped.

Regression tests for two 2026-07 bugs (see docs/decisions.md):

1. FastMCP's arg models defaulted to pydantic ``extra='ignore'``, so a
   misnamed argument (``time_range=`` on tools that take ``from_time=``)
   silently ran the query with default values. ``enforce_strict_tool_args``
   in server.py flips the shared base model to ``extra='forbid'``.

2. ``rule_ids`` passed as a JSON-array string reached Sumo as one bracketed
   literal that its backend 500s on. ``parse_id_list`` accepts both the
   comma-separated and JSON-array forms and rejects corrupt entries.
"""

from __future__ import annotations

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from sumologic_mcp.util import parse_id_list


# --- extra='forbid' on the tool surface ---


async def test_unknown_arg_rejected() -> None:
    """A misnamed argument must raise a validation error naming it."""
    from sumologic_mcp.server import mcp

    with pytest.raises(ToolError, match="time_range"):
        await mcp.call_tool(
            "run_search", {"query": "error", "time_range": "-14d"}
        )


async def test_declared_args_still_accepted() -> None:
    """Normal calls with declared args still execute."""
    from sumologic_mcp.server import mcp

    result = await mcp.call_tool("list_caches", {})
    assert result is not None


def test_multi_instance_param_is_declared_field() -> None:
    """`instances=` is injected by @multi_instance via __signature__ surgery —
    it must be a declared model field, or extra='forbid' would reject every
    fan-out call."""
    from sumologic_mcp.server import mcp

    tool = mcp._tool_manager._tools["list_match_lists"]
    model = tool.fn_metadata.arg_model
    assert "instances" in model.model_fields
    model.model_validate({"instance": "x", "instances": ""})  # must not raise


def test_fan_out_tools_do_not_require_instance() -> None:
    """Every @multi_instance tool must accept a pure fan-out call
    (instances="all" with no instance) at the validation layer. A required
    `instance` field made those calls fail pydantic with "instance: Field
    required" (docs/decisions.md).

    Decorated tools are identified by the docstring block the decorator
    appends. Hand-rolled `instances` params (the `_resolve_targets` WRITE
    tools) are exempt: their literal signatures put required ID params after
    `instance`, so it cannot take a default there."""
    from sumologic_mcp.multi import _INSTANCES_DOC
    from sumologic_mcp.server import mcp

    marker = "fans out across those instances in parallel"
    assert marker in _INSTANCES_DOC  # keep the discriminator in sync

    swept = 0
    for name, tool in mcp._tool_manager._tools.items():
        if marker not in (tool.description or ""):
            continue
        swept += 1
        model = tool.fn_metadata.arg_model
        assert "instances" in model.model_fields, f"tool {name}"
        assert not model.model_fields["instance"].is_required(), (
            f"tool {name}: `instance` is required, so instances=-only "
            f"fan-out calls fail validation"
        )
    assert swept > 40, f"sweep only matched {swept} tools — harness broken?"

    # End-to-end validation smoke on the two tools from the bug report.
    for name in ("list_insights", "list_rule_tuning_expressions"):
        model = mcp._tool_manager._tools[name].fn_metadata.arg_model
        model.model_validate({"instances": "all"})  # must not raise


async def test_all_tools_forbid_extras() -> None:
    """Every registered tool's arg model must reject unknown fields."""
    from sumologic_mcp.server import mcp

    for name, tool in mcp._tool_manager._tools.items():
        extra = tool.fn_metadata.arg_model.model_config.get("extra")
        assert extra == "forbid", f"tool {name} arg model has extra={extra!r}"


# --- parse_id_list ---


def test_parse_comma_separated() -> None:
    assert parse_id_list("MATCH-S00402, THRESHOLD-U00012") == [
        "MATCH-S00402",
        "THRESHOLD-U00012",
    ]


def test_parse_json_array() -> None:
    assert parse_id_list('["THRESHOLD-S00097"]') == ["THRESHOLD-S00097"]
    assert parse_id_list('["A-S1", "B-U2"]') == ["A-S1", "B-U2"]


def test_parse_empty_forms() -> None:
    assert parse_id_list("") == []
    assert parse_id_list("  ") == []
    assert parse_id_list("[]") == []


def test_parse_malformed_json_rejected() -> None:
    with pytest.raises(ValueError, match="does not parse"):
        parse_id_list('["THRESHOLD-S00097"')


def test_parse_json_non_string_items_rejected() -> None:
    with pytest.raises(ValueError, match="array of strings"):
        parse_id_list("[1, 2]")


def test_parse_corrupt_entry_rejected() -> None:
    # The exact garbage shape that reached Sumo as a 500: a quoted/bracketed
    # fragment surviving into a single entry.
    with pytest.raises(ValueError, match="never appear"):
        parse_id_list('MATCH-S00402,"THRESHOLD-S00097"')


# --- FastMCP internals the server depends on ---


def test_fastmcp_private_attributes_the_server_relies_on_still_exist() -> None:
    """server.py, util.py and the test suite reach into FastMCP internals
    that have no public equivalent. An mcp upgrade that renames any of them
    must fail here, naming what to re-point, rather than at startup or —
    for the strict-args hook — silently. Keep the list in sync with the uses.
    """
    from mcp.server.fastmcp.utilities.func_metadata import ArgModelBase  # util.enforce_strict_tool_args
    from sumologic_mcp.server import mcp

    tools = mcp._tool_manager._tools  # server.validate_write_policies; tests
    assert isinstance(tools, dict) and tools
    tool = next(iter(tools.values()))
    assert callable(tool.fn)  # Tool.fn: the decorated function the policies inspect
    assert isinstance(tool.description, str)  # Tool.description: the docstring the markers live in
    assert ArgModelBase.model_config.get("extra") == "forbid"  # the hook ran before registration
