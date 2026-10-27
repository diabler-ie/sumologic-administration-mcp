"""Smoke tests: the server imports and exposes its expected tool surface.

The golden file `tool_names_golden.json` records every MCP tool name that
external clients may have bound to. If a test here fails, you either:

  1. Renamed, removed, or added a tool on purpose — update the golden
     file with `uv run python scripts/update_tool_golden.py` (or regenerate
     from the assertion error message).
  2. Broke the registration pipeline — fix the code.

Either way, a rename is a breaking change for clients; don't do it silently.
"""

from __future__ import annotations

import json
from pathlib import Path


GOLDEN_PATH = Path(__file__).parent / "tool_names_golden.json"


def _current_tool_names() -> list[str]:
    from sumologic_mcp.server import mcp
    return sorted(mcp._tool_manager._tools.keys())


def test_server_imports() -> None:
    """Importing the server must not raise."""
    from sumologic_mcp.server import mcp  # noqa: F401


def test_tool_names_match_golden() -> None:
    """No tool renames, removals, or unreviewed additions."""
    current = _current_tool_names()
    golden = json.loads(GOLDEN_PATH.read_text())

    missing = sorted(set(golden) - set(current))
    added = sorted(set(current) - set(golden))

    assert not missing and not added, (
        f"Tool surface drift detected.\n"
        f"  Missing (removed/renamed): {missing}\n"
        f"  Added (new tools):         {added}\n"
        f"If intentional, update {GOLDEN_PATH.name}."
    )


def test_every_tool_module_registers() -> None:
    """Dynamic registration should pick up every module with `register_tools`."""
    import importlib
    import pkgutil
    from sumologic_mcp import tools as tools_pkg

    modules_with_register = []
    for mod_info in pkgutil.iter_modules(tools_pkg.__path__):
        module = importlib.import_module(f"{tools_pkg.__name__}.{mod_info.name}")
        if callable(getattr(module, "register_tools", None)):
            modules_with_register.append(mod_info.name)

    assert len(modules_with_register) >= 15, (
        f"Expected at least 15 tool modules, found {len(modules_with_register)}: "
        f"{modules_with_register}"
    )
