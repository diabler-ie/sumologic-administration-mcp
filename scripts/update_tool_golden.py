#!/usr/bin/env python3
"""Regenerate tests/tool_names_golden.json from the current tool surface."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from sumologic_mcp.server import mcp  # noqa: E402

tool_names = sorted(mcp._tool_manager._tools.keys())

golden_path = Path(__file__).resolve().parents[1] / "tests" / "tool_names_golden.json"
golden_path.write_text(json.dumps(tool_names, indent=2) + "\n")

print(f"Wrote {len(tool_names)} tool names to {golden_path}")
