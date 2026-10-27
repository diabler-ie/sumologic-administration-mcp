"""Unit tests for multi-instance fan-out decorator."""

from __future__ import annotations

import asyncio
import inspect
import json
from unittest.mock import patch, MagicMock

import pytest

from sumologic_mcp.multi import multi_instance, multi_apply, _resolve_instances, _format_multi_response
from sumologic_mcp.util import write_tool


# --- Helpers ---

def _make_tool(doc: str = "[READ] A test tool.", is_write: bool = False):
    """Create a minimal async function to decorate.

    Keeps the docstring marker and the @write_tool decorator in lockstep so
    multi_instance's consistency check accepts the result. Use the
    ``is_write`` flag rather than putting ``[WRITE]`` in ``doc`` directly.
    """
    async def my_tool(instance: str, value: str = "default") -> str:
        return json.dumps({"instance": instance, "value": value})
    my_tool.__doc__ = doc
    if is_write:
        write_tool(my_tool)
    return my_tool


def _make_registry_mock(names: list[str]):
    """Build a mock registry with the given child instance names."""
    mock = MagicMock()
    mock.list_child_names.return_value = names
    mock.get.side_effect = lambda n: (
        MagicMock(name=n) if n in names
        else (_ for _ in ()).throw(ValueError(f"Instance '{n}' not registered. Available: {', '.join(names)}."))
    )
    return mock


# --- _resolve_instances ---

class TestResolveInstances:
    def test_comma_separated(self) -> None:
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["a", "b", "c"])):
            assert _resolve_instances("a,b") == ["a", "b"]

    def test_all_keyword(self) -> None:
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["x", "y"])):
            assert _resolve_instances("all") == ["x", "y"]

    def test_all_case_insensitive(self) -> None:
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["x"])):
            assert _resolve_instances("ALL") == ["x"]

    def test_empty_raises(self) -> None:
        with pytest.raises(ValueError, match="empty"):
            _resolve_instances("")

    def test_all_no_children_raises(self) -> None:
        with patch("sumologic_mcp.multi.registry", _make_registry_mock([])):
            with pytest.raises(ValueError, match="No child instances"):
                _resolve_instances("all")

    def test_invalid_name_raises(self) -> None:
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["a"])):
            with pytest.raises(ValueError, match="not registered"):
                _resolve_instances("nonexistent")

    def test_duplicate_names_deduped(self) -> None:
        """"acme,acme" must not run a WRITE twice while the name-keyed
        envelope silently reports a single target."""
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["a", "b"])):
            assert _resolve_instances("a,a,b,a") == ["a", "b"]


# --- _format_multi_response ---

class TestFormatMultiResponse:
    def test_success_only(self) -> None:
        r = _format_multi_response({"a": "ok", "b": "ok"}, {}, is_write=False)
        assert r["multi_instance"] is True
        assert r["total_instances"] == 2
        assert r["succeeded"] == 2
        assert r["failed"] == 0
        assert "write_warning" not in r

    def test_write_warning(self) -> None:
        r = _format_multi_response({"a": "ok"}, {}, is_write=True)
        assert "write_warning" in r
        assert "WRITE" in r["write_warning"]

    def test_partial_failure(self) -> None:
        r = _format_multi_response({"a": "ok"}, {"b": "boom"}, is_write=False)
        assert r["succeeded"] == 1
        assert r["failed"] == 1
        assert r["errors"] == {"b": "boom"}


# --- @multi_instance decorator ---

class TestMultiInstanceDecorator:
    async def test_single_instance_passthrough(self) -> None:
        tool = multi_instance(_make_tool())
        result = await tool(instance="test-inst", value="hello")
        parsed = json.loads(result)
        assert parsed == {"instance": "test-inst", "value": "hello"}

    async def test_multi_instance_fan_out(self) -> None:
        tool = multi_instance(_make_tool())
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["a", "b"])):
            result = await tool(instances="a,b", value="v")
        parsed = json.loads(result)
        assert parsed["multi_instance"] is True
        assert parsed["succeeded"] == 2
        assert "a" in parsed["results"]
        assert "b" in parsed["results"]
        assert parsed["results"]["a"]["instance"] == "a"
        assert parsed["results"]["b"]["instance"] == "b"

    async def test_instances_all(self) -> None:
        tool = multi_instance(_make_tool())
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["x", "y", "z"])):
            result = await tool(instances="all", value="v")
        parsed = json.loads(result)
        assert parsed["total_instances"] == 3
        assert set(parsed["results"].keys()) == {"x", "y", "z"}

    async def test_partial_failure(self) -> None:
        async def flaky_tool(instance: str) -> str:
            if instance == "bad":
                raise RuntimeError("connection failed")
            return json.dumps({"ok": True})
        flaky_tool.__doc__ = "[READ] Flaky."

        tool = multi_instance(flaky_tool)
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["good", "bad"])):
            result = await tool(instances="good,bad")
        parsed = json.loads(result)
        assert parsed["succeeded"] == 1
        assert parsed["failed"] == 1
        assert "good" in parsed["results"]
        assert "bad" in parsed["errors"]
        assert "connection failed" in parsed["errors"]["bad"]

    async def test_error_envelope_counts_as_failure(self) -> None:
        """Tools report many failures by RETURNING {"status": "error"} rather
        than raising (validation returns, explicit >=400 branches). Those must
        not inflate the succeeded count — an all-error fan-out used to report
        "succeeded: N, failed: 0"."""
        async def envelope_tool(instance: str) -> str:
            if instance == "bad":
                return json.dumps({"status": "error", "message": "HTTP 400: nope"})
            return json.dumps({"status": "success", "data": 1})
        envelope_tool.__doc__ = "[READ] t."

        tool = multi_instance(envelope_tool)
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["good", "bad"])):
            result = await tool(instances="good,bad")
        parsed = json.loads(result)
        assert parsed["succeeded"] == 1
        assert parsed["failed"] == 1
        assert "good" in parsed["results"]
        assert parsed["errors"]["bad"] == "HTTP 400: nope"

    async def test_duplicate_instances_execute_once(self) -> None:
        calls: list[str] = []

        async def counting_tool(instance: str) -> str:
            calls.append(instance)
            return json.dumps({"ok": True})
        counting_tool.__doc__ = "[READ] t."

        tool = multi_instance(counting_tool)
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["a"])):
            result = await tool(instances="a,a,a")
        assert calls == ["a"]
        assert json.loads(result)["total_instances"] == 1

    async def test_write_warning_when_decorated(self) -> None:
        tool = multi_instance(_make_tool("[WRITE] Dangerous tool.", is_write=True))
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["a"])):
            result = await tool(instances="a")
        parsed = json.loads(result)
        assert "write_warning" in parsed

    async def test_no_write_warning_for_read(self) -> None:
        tool = multi_instance(_make_tool("[READ] Safe tool."))
        with patch("sumologic_mcp.multi.registry", _make_registry_mock(["a"])):
            result = await tool(instances="a")
        parsed = json.loads(result)
        assert "write_warning" not in parsed

    def test_marker_decorator_mismatch_raises(self) -> None:
        # docstring says [WRITE] but @write_tool wasn't applied
        with pytest.raises(RuntimeError, match="must agree"):
            multi_instance(_make_tool("[WRITE] Mislabelled.", is_write=False))

        # @write_tool applied but docstring missing [WRITE]
        with pytest.raises(RuntimeError, match="must agree"):
            multi_instance(_make_tool("[READ] Mislabelled.", is_write=True))

    def test_signature_has_instances_param(self) -> None:
        tool = multi_instance(_make_tool())
        sig = inspect.signature(tool)
        assert "instances" in sig.parameters
        p = sig.parameters["instances"]
        assert p.default == ""
        assert p.annotation is str

    def test_signature_instance_is_optional(self) -> None:
        """Pure fan-out calls (instances= only) must pass schema validation —
        a required `instance` made instances="all" fail pydantic with
        "instance: Field required" (docs/decisions.md)."""
        tool = multi_instance(_make_tool())
        sig = inspect.signature(tool)
        assert sig.parameters["instance"].default == ""

    def test_signature_later_required_params_survive(self) -> None:
        """Making `instance` optional must not break tools with required
        params after it (keyword-only kind sidesteps the non-default-after-
        default rule)."""
        async def two_required(instance: str, item_id: str) -> str:
            return item_id
        two_required.__doc__ = "[READ] t."
        tool = multi_instance(two_required)
        sig = inspect.signature(tool)
        assert sig.parameters["instance"].default == ""
        assert sig.parameters["item_id"].default is inspect.Parameter.empty
        assert all(
            p.kind is inspect.Parameter.KEYWORD_ONLY
            for p in sig.parameters.values()
        )

    async def test_no_target_raises(self) -> None:
        tool = multi_instance(_make_tool())
        with pytest.raises(ValueError, match="No target instance"):
            await tool(value="v")

    async def test_empty_instance_kwarg_raises(self) -> None:
        """The schema default instance="" must not leak through as a lookup."""
        tool = multi_instance(_make_tool())
        with pytest.raises(ValueError, match="No target instance"):
            await tool(instance="", instances="")

    def test_docstring_preserved(self) -> None:
        tool = multi_instance(_make_tool("[READ] Original doc."))
        assert tool.__doc__.startswith("[READ] Original doc.")
        # ...and the injected param is documented for LLM callers.
        assert "instances:" in tool.__doc__


# --- multi_apply helper ---

class TestMultiApply:
    async def test_all_success(self) -> None:
        async def op(name: str) -> dict:
            return {"status": "success", "instance": name}

        out = await multi_apply(["a", "b", "c"], op, tool_name="test_op")
        assert out["multi_instance"] is True
        assert out["succeeded"] == 3
        assert out["failed"] == 0
        assert set(out["results"].keys()) == {"a", "b", "c"}

    async def test_partial_failure(self) -> None:
        async def op(name: str) -> dict:
            if name == "bad":
                raise RuntimeError("boom")
            return {"ok": True}

        out = await multi_apply(["good", "bad"], op, tool_name="test_op")
        assert out["succeeded"] == 1
        assert out["failed"] == 1
        assert "good" in out["results"]
        assert out["errors"]["bad"] == "boom"

    async def test_error_envelope_routed_to_errors(self) -> None:
        """apply_one callables normally raise on failure, but some report it
        by returning an error envelope — those must count as failures."""
        async def op(name: str) -> dict:
            return {"status": "error", "message": "backend said no"}

        out = await multi_apply(["a"], op, tool_name="t")
        assert out["succeeded"] == 0
        assert out["failed"] == 1
        assert out["errors"]["a"] == "backend said no"

    async def test_write_warning_when_is_write(self) -> None:
        async def op(name: str) -> dict:
            return {}

        out = await multi_apply(["a"], op, is_write=True, tool_name="t")
        assert "write_warning" in out

    async def test_no_write_warning_for_read(self) -> None:
        async def op(name: str) -> dict:
            return {}

        out = await multi_apply(["a"], op, is_write=False, tool_name="t")
        assert "write_warning" not in out

    async def test_empty_target_list(self) -> None:
        async def op(name: str) -> dict:
            return {}

        out = await multi_apply([], op, tool_name="t")
        assert out["total_instances"] == 0
        assert out["succeeded"] == 0
