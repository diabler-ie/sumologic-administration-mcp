"""Unit tests for CSE pagination logic in client.py."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

import pytest

from sumologic_mcp.client import CSE_PAGE_SIZE, paginate_cse


def _make_cse_response(objects: list[dict], total: int) -> dict:
    """Build a CSE API response envelope."""
    return {"data": {"objects": objects, "total": total}}


def _make_objects(start: int, count: int) -> list[dict]:
    """Generate numbered stub objects."""
    return [{"id": str(i), "name": f"item-{i}"} for i in range(start, start + count)]


class TestCsePageSize:
    def test_page_size_is_reasonable_minimum(self) -> None:
        assert CSE_PAGE_SIZE >= 10, "Page size too small — would cause excessive API calls"


class TestPaginateCseSinglePage:
    @pytest.fixture
    def mock_request(self):
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as m:
            yield m

    async def test_single_page_all_items(self, mock_request: AsyncMock) -> None:
        objects = _make_objects(0, 5)
        mock_request.return_value = _make_cse_response(objects, total=5)

        result = await paginate_cse("test-instance", "/sec/v1/signals")

        assert len(result.items) == 5
        assert result.truncated is False
        mock_request.assert_called_once()

    async def test_sends_correct_limit(self, mock_request: AsyncMock) -> None:
        mock_request.return_value = _make_cse_response([], total=0)

        await paginate_cse("test-instance", "/sec/v1/signals")

        call_args = mock_request.call_args
        path = call_args[0][2]
        assert f"limit={CSE_PAGE_SIZE}" in path

    async def test_limit_does_not_exceed_100(self, mock_request: AsyncMock) -> None:
        mock_request.return_value = _make_cse_response([], total=0)

        await paginate_cse("test-instance", "/sec/v1/signals")

        call_args = mock_request.call_args
        path = call_args[0][2]
        import re
        m = re.search(r"limit=(\d+)", path)
        assert m, f"No limit= param found in path: {path}"
        limit_val = int(m.group(1))
        assert limit_val <= 100, (
            f"limit={limit_val} exceeds CSE API max of 100 — "
            f"the /signals endpoint returns HTTP 400 for limit > 100"
        )

    async def test_empty_results(self, mock_request: AsyncMock) -> None:
        mock_request.return_value = _make_cse_response([], total=0)

        result = await paginate_cse("test-instance", "/sec/v1/signals")

        assert result.items == []
        assert result.truncated is False

    async def test_max_items_truncates(self, mock_request: AsyncMock) -> None:
        objects = _make_objects(0, 50)
        mock_request.return_value = _make_cse_response(objects, total=200)

        result = await paginate_cse("test-instance", "/sec/v1/signals", max_items=30)

        assert len(result.items) == 30
        assert result.truncated is True


class TestPaginateCseMultiPage:
    @pytest.fixture
    def mock_request(self):
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as m:
            yield m

    async def test_fetches_remaining_pages(self, mock_request: AsyncMock) -> None:
        page1 = _make_objects(0, CSE_PAGE_SIZE)
        page2 = _make_objects(CSE_PAGE_SIZE, 30)
        total = CSE_PAGE_SIZE + 30

        mock_request.side_effect = [
            _make_cse_response(page1, total=total),
            _make_cse_response(page2, total=total),
        ]

        result = await paginate_cse("test-instance", "/sec/v1/signals")

        assert len(result.items) == total
        assert result.truncated is False
        assert mock_request.call_count == 2

    async def test_second_page_uses_correct_offset(self, mock_request: AsyncMock) -> None:
        page1 = _make_objects(0, CSE_PAGE_SIZE)
        page2 = _make_objects(CSE_PAGE_SIZE, 10)
        total = CSE_PAGE_SIZE + 10

        mock_request.side_effect = [
            _make_cse_response(page1, total=total),
            _make_cse_response(page2, total=total),
        ]

        await paginate_cse("test-instance", "/sec/v1/signals")

        second_call_path = mock_request.call_args_list[1][0][2]
        assert f"offset={CSE_PAGE_SIZE}" in second_call_path

    async def test_max_items_caps_multi_page(self, mock_request: AsyncMock) -> None:
        page1 = _make_objects(0, CSE_PAGE_SIZE)
        total = 500

        mock_request.side_effect = [
            _make_cse_response(page1, total=total),
        ]

        result = await paginate_cse("test-instance", "/sec/v1/signals", max_items=50)

        assert len(result.items) == 50
        assert result.truncated is True
        assert mock_request.call_count == 1

    async def test_truncated_true_when_total_exceeds_max_items(self, mock_request: AsyncMock) -> None:
        objects = _make_objects(0, 10)
        mock_request.return_value = _make_cse_response(objects, total=10)

        result = await paginate_cse("test-instance", "/sec/v1/signals", max_items=5)
        assert result.truncated is True

        result2 = await paginate_cse("test-instance", "/sec/v1/signals", max_items=10)
        assert result2.truncated is False

        result3 = await paginate_cse("test-instance", "/sec/v1/signals", max_items=20)
        assert result3.truncated is False


class TestPaginateCsePathHandling:
    @pytest.fixture
    def mock_request(self):
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as m:
            m.return_value = _make_cse_response([], total=0)
            yield m

    async def test_path_without_query_params(self, mock_request: AsyncMock) -> None:
        await paginate_cse("test-instance", "/sec/v1/signals")

        path = mock_request.call_args[0][2]
        assert "/sec/v1/signals?" in path

    async def test_path_with_existing_query_params(self, mock_request: AsyncMock) -> None:
        await paginate_cse("test-instance", "/sec/v1/signals?q=status%3Anew")

        path = mock_request.call_args[0][2]
        assert "/sec/v1/signals?q=status%3Anew&" in path
        assert "limit=" in path
