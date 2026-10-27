"""create_partition read-back of isIncludedInDefaultSearch.

On non-Flex orgs POST /v1/partitions returns 200 and silently stores the
tier default for isIncludedInDefaultSearch instead of the requested value
(api_gotchas § isIncludedInDefaultSearch is fixed by tier). The tool reads
the partition back and warns when the flag did not land.
"""

from __future__ import annotations

from sumologic_mcp.tools.partitions import _default_search_flag_warning


def test_flag_persisted_as_requested_is_quiet() -> None:
    assert _default_search_flag_warning("p", "Continuous", True, True) is None
    assert _default_search_flag_warning("p", "Infrequent", False, False) is None


def test_flag_silently_flipped_warns() -> None:
    msg = _default_search_flag_warning("palo_ai", "Continuous", False, True)
    assert msg is not None
    assert "requested as False" in msg
    assert "persisted True" in msg
    assert "_index=palo_ai" in msg


def test_readback_unavailable_is_quiet() -> None:
    # None = read-back failed; the tool reports that separately.
    assert _default_search_flag_warning("p", "Continuous", False, None) is None
