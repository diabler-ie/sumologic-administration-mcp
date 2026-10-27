"""Scheduled view tool helpers: start-time normalization and tz validation.

The API requires RFC3339 startTime and rejects bad time zones with opaque
400s; both are normalized/validated client-side (added 2026-07-22 alongside
the scheduled-view tool module).
"""

from __future__ import annotations

import re

import pytest

from sumologic_mcp.tools.scheduled_views import (
    _rfc3339_start_time,
    _validate_time_zone,
)

_RFC3339_Z = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


def test_bare_date_becomes_midnight_utc() -> None:
    assert _rfc3339_start_time("2026-01-01") == "2026-01-01T00:00:00Z"


def test_naive_timestamp_gets_z_appended() -> None:
    assert _rfc3339_start_time("2026-01-01T05:00:00") == "2026-01-01T05:00:00Z"


def test_zulu_timestamp_passes_through() -> None:
    assert _rfc3339_start_time("2026-01-01T05:00:00Z") == "2026-01-01T05:00:00Z"


def test_offset_timestamp_passes_through() -> None:
    assert (
        _rfc3339_start_time("2026-01-01T05:00:00+02:00")
        == "2026-01-01T05:00:00+02:00"
    )


def test_relative_time_resolves_to_rfc3339() -> None:
    assert _RFC3339_Z.match(_rfc3339_start_time("-30d"))


def test_now_resolves_to_rfc3339() -> None:
    assert _RFC3339_Z.match(_rfc3339_start_time("now"))


def test_junk_start_time_rejected() -> None:
    with pytest.raises(ValueError, match="start_time"):
        _rfc3339_start_time("january first")


def test_bad_relative_unit_rejected() -> None:
    # parse_time raises for unsupported units — must not pass through.
    with pytest.raises(ValueError):
        _rfc3339_start_time("-30q")


def test_valid_time_zones_accepted() -> None:
    assert _validate_time_zone("UTC") == "UTC"
    assert _validate_time_zone("America/New_York") == "America/New_York"


def test_invalid_time_zone_rejected() -> None:
    with pytest.raises(ValueError, match="IANA"):
        _validate_time_zone("Mars/Olympus_Mons")
