"""Unit tests for utility functions."""

from __future__ import annotations

import os
import re
import stat
from datetime import datetime, timezone

import pytest

import json

from sumologic_mcp.util import ensure_private_dir, parse_time, tool_safe


class TestEnsurePrivateDir:
    """Private-dir guard shared by approval signal files and cache mirrors —
    the paths under the world-writable temp root that can carry secrets."""

    def test_creates_with_0700(self, tmp_path) -> None:
        d = tmp_path / "private"
        ensure_private_dir(str(d))
        assert d.is_dir()
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o700

    def test_tightens_existing_loose_dir(self, tmp_path) -> None:
        d = tmp_path / "loose"
        d.mkdir()
        os.chmod(d, 0o755)
        ensure_private_dir(str(d))
        assert stat.S_IMODE(os.stat(d).st_mode) == 0o700

    def test_rejects_symlink(self, tmp_path) -> None:
        """A pre-planted symlink would redirect our writes into an
        attacker-chosen directory — must be refused, not followed."""
        target = tmp_path / "target"
        target.mkdir()
        link = tmp_path / "link"
        link.symlink_to(target)
        with pytest.raises(OSError, match="symlink"):
            ensure_private_dir(str(link))

    def test_rejects_regular_file(self, tmp_path) -> None:
        f = tmp_path / "file"
        f.write_text("x")
        with pytest.raises(OSError):
            ensure_private_dir(str(f))


class TestParseTime:
    def test_now(self) -> None:
        result = parse_time("now")
        assert re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", result)

    def test_relative_minutes(self) -> None:
        result = parse_time("-5m")
        assert re.match(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}", result)
        parsed = datetime.strptime(result, "%Y-%m-%dT%H:%M:%S")
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        diff = now - parsed
        assert 4 * 60 <= diff.total_seconds() <= 6 * 60

    def test_relative_hours(self) -> None:
        result = parse_time("-1h")
        parsed = datetime.strptime(result, "%Y-%m-%dT%H:%M:%S")
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        diff = now - parsed
        assert 55 * 60 <= diff.total_seconds() <= 65 * 60

    def test_relative_days(self) -> None:
        result = parse_time("-7d")
        parsed = datetime.strptime(result, "%Y-%m-%dT%H:%M:%S")
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        diff = now - parsed
        assert 6.9 * 86400 <= diff.total_seconds() <= 7.1 * 86400

    def test_iso_passthrough(self) -> None:
        iso = "2026-05-01T10:30:00"
        assert parse_time(iso) == iso

    def test_iso_with_timezone_passthrough(self) -> None:
        iso = "2026-05-01T10:30:00Z"
        assert parse_time(iso) == iso

    def test_relative_weeks(self) -> None:
        result = parse_time("-2w")
        parsed = datetime.strptime(result, "%Y-%m-%dT%H:%M:%S")
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        diff = now - parsed
        assert 13.9 * 86400 <= diff.total_seconds() <= 14.1 * 86400

    def test_unknown_unit_raises(self) -> None:
        with pytest.raises(ValueError, match="Invalid relative time"):
            parse_time("-5y")

    def test_unparseable_relative_raises(self) -> None:
        with pytest.raises(ValueError, match="Invalid relative time"):
            parse_time("-abch")

    # Sumo reads a search job's from/to as wall-clock in its timeZone, so a
    # relative value must be a wall-clock reading in that zone (verified live
    # 2026-09-03: UTC-computed bounds + America/Chicago shifted the window 5h).
    def test_relative_computed_in_requested_zone(self) -> None:
        from zoneinfo import ZoneInfo
        utc_now = datetime.strptime(parse_time("now"), "%Y-%m-%dT%H:%M:%S")
        local_now = datetime.strptime(
            parse_time("now", "America/Chicago"), "%Y-%m-%dT%H:%M:%S",
        )
        offset = datetime.now(ZoneInfo("America/Chicago")).utcoffset()
        assert offset is not None and offset.total_seconds() != 0
        assert abs(((local_now - utc_now) - offset).total_seconds()) < 5

    def test_relative_hours_in_zone(self) -> None:
        from zoneinfo import ZoneInfo
        parsed = datetime.strptime(
            parse_time("-1h", "Europe/Berlin"), "%Y-%m-%dT%H:%M:%S",
        )
        now_local = datetime.now(ZoneInfo("Europe/Berlin")).replace(tzinfo=None)
        assert 55 * 60 <= (now_local - parsed).total_seconds() <= 65 * 60

    def test_utc_aliases_accepted(self) -> None:
        for tz in ("UTC", "utc", "Etc/UTC", "Z", "GMT", ""):
            assert re.match(r"\d{4}-\d{2}-\d{2}T", parse_time("-5m", tz))

    def test_unresolvable_zone_rejected_for_relative(self) -> None:
        with pytest.raises(ValueError, match="IANA zone name"):
            parse_time("-1h", "Not/AZone")

    def test_unresolvable_zone_ignored_for_absolute(self) -> None:
        iso = "2026-05-01T10:30:00"
        assert parse_time(iso, "Not/AZone") == iso


class TestToolSafe:
    async def test_returns_result_when_no_exception(self) -> None:
        @tool_safe
        async def good_tool() -> str:
            return '{"status": "success"}'

        result = await good_tool()
        assert result == '{"status": "success"}'

    async def test_catches_exception_returns_error_envelope(self) -> None:
        @tool_safe
        async def bad_tool() -> str:
            raise ValueError("boom")

        result = await bad_tool()
        parsed = json.loads(result)
        assert parsed["status"] == "error"
        assert parsed["message"] == "boom"

    async def test_preserves_function_name(self) -> None:
        @tool_safe
        async def my_named_tool() -> str:
            return ""

        assert my_named_tool.__name__ == "my_named_tool"


class TestParseBoolArg:
    """String booleans: "yes"/"1"/"True " used to be applied as False."""

    def test_true_false_any_case_and_whitespace(self) -> None:
        from sumologic_mcp.util import parse_bool_arg
        assert parse_bool_arg("true", "x") is True
        assert parse_bool_arg(" TRUE ", "x") is True
        assert parse_bool_arg("False", "x") is False

    def test_empty_means_keep_current(self) -> None:
        from sumologic_mcp.util import parse_bool_arg
        assert parse_bool_arg("", "x") is None
        assert parse_bool_arg("   ", "x") is None

    def test_anything_else_is_an_error_not_false(self) -> None:
        from sumologic_mcp.util import parse_bool_arg
        for bad in ("yes", "1", "on", "enabled", "flase"):
            with pytest.raises(ValueError, match='x must be "true", "false"'):
                parse_bool_arg(bad, "x")
