"""Unit tests for client.py: request_json error handling and paginate_offset."""

from __future__ import annotations

import asyncio
import threading
from unittest.mock import AsyncMock, MagicMock, patch

import httpx
import pytest

from sumologic_mcp.client import _request_with_retry, paginate_offset, request_json


def _mock_response(status_code: int = 200, json_data: dict = None, text: str = "") -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.json.return_value = json_data or {}
    resp.text = text or str(json_data)
    resp.content = (text or str(json_data)).encode()
    return resp


class TestRequestJson:
    @pytest.fixture
    def mock_request(self):
        with patch("sumologic_mcp.client.request", new_callable=AsyncMock) as m:
            yield m

    async def test_returns_parsed_json(self, mock_request: AsyncMock) -> None:
        mock_request.return_value = _mock_response(200, {"data": [1, 2, 3]})

        result = await request_json("test", "GET", "/v1/test")
        assert result == {"data": [1, 2, 3]}

    async def test_raises_on_4xx(self, mock_request: AsyncMock) -> None:
        mock_request.return_value = _mock_response(400, text="Bad Request")

        with pytest.raises(RuntimeError, match="HTTP 400"):
            await request_json("test", "GET", "/v1/test")

    async def test_raises_on_5xx(self, mock_request: AsyncMock) -> None:
        mock_request.return_value = _mock_response(500, text="Internal Server Error")

        with pytest.raises(RuntimeError, match="HTTP 500"):
            await request_json("test", "GET", "/v1/test")

    async def test_error_includes_path(self, mock_request: AsyncMock) -> None:
        mock_request.return_value = _mock_response(404, text="Not Found")

        with pytest.raises(RuntimeError, match="/v1/missing"):
            await request_json("test", "GET", "/v1/missing")


class TestPaginateOffset:
    @pytest.fixture
    def mock_request_json(self):
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as m:
            yield m

    async def test_single_page(self, mock_request_json: AsyncMock) -> None:
        mock_request_json.return_value = {"data": [{"id": 1}, {"id": 2}]}

        result = await paginate_offset("test", "GET", "/v1/collectors", "data", page_size=100)

        assert len(result.items) == 2
        assert result.truncated is False

    async def test_multiple_pages(self, mock_request_json: AsyncMock) -> None:
        page1 = {"data": [{"id": i} for i in range(100)]}
        page2 = {"data": [{"id": i} for i in range(100, 130)]}
        mock_request_json.side_effect = [page1, page2]

        result = await paginate_offset("test", "GET", "/v1/collectors", "data", page_size=100)

        assert len(result.items) == 130
        assert result.truncated is False
        assert mock_request_json.call_count == 2

    async def test_max_items_truncates(self, mock_request_json: AsyncMock) -> None:
        page = {"data": [{"id": i} for i in range(100)]}
        mock_request_json.return_value = page

        result = await paginate_offset("test", "GET", "/v1/collectors", "data", page_size=100, max_items=50)

        assert len(result.items) == 50
        assert result.truncated is True

    async def test_empty_response(self, mock_request_json: AsyncMock) -> None:
        mock_request_json.return_value = {"data": []}

        result = await paginate_offset("test", "GET", "/v1/collectors", "data")

        assert result.items == []
        assert result.truncated is False

    async def test_offset_increments_correctly(self, mock_request_json: AsyncMock) -> None:
        page1 = {"data": [{"id": i} for i in range(50)]}
        page2 = {"data": [{"id": i} for i in range(50, 80)]}
        mock_request_json.side_effect = [page1, page2]

        await paginate_offset("test", "GET", "/v1/test", "data", page_size=50)

        second_call_path = mock_request_json.call_args_list[1][0][2]
        assert "offset=50" in second_call_path

    async def test_stops_when_fewer_items_than_page_size(self, mock_request_json: AsyncMock) -> None:
        page = {"data": [{"id": 1}]}
        mock_request_json.return_value = page

        result = await paginate_offset("test", "GET", "/v1/test", "data", page_size=100)

        assert mock_request_json.call_count == 1
        assert len(result.items) == 1


class TestRetryMethodGating:
    """Gateway 502/503/504 and read-phase failures after the request reached
    the server are ambiguous — the write may have committed (observed in the
    field: a tuning-expression create that returned a gateway error had
    persisted). Only idempotent methods auto-retry those; POST surfaces the
    ambiguity to the caller instead of risking a duplicate resource.
    429 and connect/write-phase failures retry for every method — the server
    demonstrably did not process the request."""

    def _client(self, side_effect=None, return_value=None) -> MagicMock:
        client = MagicMock()
        client.request = AsyncMock(side_effect=side_effect, return_value=return_value)
        return client

    async def test_post_not_retried_on_502(self) -> None:
        client = self._client(return_value=_mock_response(502, text="bad gateway"))
        resp = await _request_with_retry(client, "POST", "http://x/y")
        assert resp.status_code == 502
        assert client.request.await_count == 1

    async def test_get_retried_on_502(self) -> None:
        client = self._client(side_effect=[
            _mock_response(502, text="bad gateway"),
            _mock_response(200, {"ok": 1}),
        ])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "GET", "http://x/y")
        assert resp.status_code == 200
        assert client.request.await_count == 2

    async def test_post_readtimeout_raises_immediately(self) -> None:
        client = self._client(side_effect=httpx.ReadTimeout("timed out"))
        with pytest.raises(httpx.ReadTimeout):
            await _request_with_retry(client, "POST", "http://x/y")
        assert client.request.await_count == 1

    async def test_get_retried_on_readtimeout(self) -> None:
        client = self._client(side_effect=[
            httpx.ReadTimeout("timed out"),
            _mock_response(200, {"ok": 1}),
        ])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "GET", "http://x/y")
        assert resp.status_code == 200
        assert client.request.await_count == 2

    async def test_post_writetimeout_raises_immediately(self) -> None:
        """A write timeout is NOT proof of non-delivery: async writes are
        buffered, so the kernel can flush the full request after the
        client-side timeout fires — POST must not retry."""
        client = self._client(side_effect=httpx.WriteTimeout("timed out"))
        with pytest.raises(httpx.WriteTimeout):
            await _request_with_retry(client, "POST", "http://x/y")
        assert client.request.await_count == 1

    async def test_get_retried_on_writetimeout(self) -> None:
        client = self._client(side_effect=[
            httpx.WriteTimeout("timed out"),
            _mock_response(200, {"ok": 1}),
        ])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "GET", "http://x/y")
        assert resp.status_code == 200
        assert client.request.await_count == 2

    async def test_post_retried_on_429(self) -> None:
        rate_limited = _mock_response(429, text="slow down")
        rate_limited.headers = {"Retry-After": "0"}
        client = self._client(side_effect=[rate_limited, _mock_response(201, {"id": "1"})])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "POST", "http://x/y")
        assert resp.status_code == 201
        assert client.request.await_count == 2

    async def test_post_retried_on_connect_error(self) -> None:
        client = self._client(side_effect=[
            httpx.ConnectError("connection refused"),
            _mock_response(201, {"id": "1"}),
        ])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "POST", "http://x/y")
        assert resp.status_code == 201
        assert client.request.await_count == 2

    # httpx.ConnectTimeout / PoolTimeout subclass TimeoutException, not
    # ConnectError — before 2026-09-03 they escaped on attempt one for every
    # method, although a connect-phase timeout proves the request never left.
    async def test_post_retried_on_connect_timeout(self) -> None:
        client = self._client(side_effect=[
            httpx.ConnectTimeout("connect timed out"),
            _mock_response(201, {"id": "1"}),
        ])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "POST", "http://x/y")
        assert resp.status_code == 201
        assert client.request.await_count == 2

    async def test_get_retried_on_pool_timeout(self) -> None:
        client = self._client(side_effect=[
            httpx.PoolTimeout("pool exhausted"),
            _mock_response(200, {"ok": True}),
        ])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "GET", "http://x/y")
        assert resp.status_code == 200
        assert client.request.await_count == 2

    async def test_connect_timeout_exhausts_retries_then_raises(self) -> None:
        client = self._client(side_effect=httpx.ConnectTimeout("connect timed out"))
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            with pytest.raises(httpx.ConnectTimeout):
                await _request_with_retry(client, "GET", "http://x/y", max_retries=2)
        assert client.request.await_count == 3


class TestSharedClientPerRequestAuth:
    """Credential rotation must never tear down the shared per-base_url
    connection pool: the client carries no credentials and request() passes
    the instance's auth per call from the registry — so re-registering an
    instance with new keys cannot disturb other instances mid-flight."""

    async def test_auth_from_registry_and_pool_shared_per_base_url(self) -> None:
        from sumologic_mcp import client as client_mod

        inst_a = MagicMock(base_url="https://api.x.com/api", access_id="idA", access_key="keyA")
        inst_b = MagicMock(base_url="https://api.x.com/api", access_id="idB", access_key="keyB")
        registry = MagicMock()
        registry.get.side_effect = lambda n: {"a": inst_a, "b": inst_b}[n]

        clients: dict = {}
        transports: dict = {}
        try:
            with (
                patch.object(client_mod, "registry", registry),
                patch.object(client_mod, "_clients", clients),
                patch.object(client_mod, "_transports", transports),
                patch.object(client_mod, "_request_with_retry", new_callable=AsyncMock) as rwr,
            ):
                await client_mod.request("a", "GET", "/v1/thing")
                await client_mod.request("b", "GET", "/v1/thing")
                await client_mod.request("a", "GET", "/v1/other")

            first_client = rwr.call_args_list[0].args[0]
            second_client = rwr.call_args_list[1].args[0]
            third_client = rwr.call_args_list[2].args[0]
            # Same base_url → one shared pool; different access_id → own
            # client (own cookie jar) on that pool; same tenant → same client.
            assert first_client is not second_client
            assert first_client is third_client
            assert first_client._transport is second_client._transport
            assert len(transports) == 1 and len(clients) == 2
            assert rwr.call_args_list[0].kwargs["auth"] == ("idA", "keyA")
            assert rwr.call_args_list[1].kwargs["auth"] == ("idB", "keyB")
        finally:
            for c in clients.values():
                await c.aclose()
            for t in transports.values():
                await t.aclose()

    async def test_rotation_keeps_pool_and_old_client_open(self) -> None:
        """Re-registering with a new access_id must not close anything:
        the new key gets a fresh client on the same pool."""
        from sumologic_mcp import client as client_mod

        inst = MagicMock(base_url="https://api.x.com/api", access_id="idA", access_key="keyA")
        registry = MagicMock()
        registry.get.side_effect = lambda n: inst

        clients: dict = {}
        transports: dict = {}
        try:
            with (
                patch.object(client_mod, "registry", registry),
                patch.object(client_mod, "_clients", clients),
                patch.object(client_mod, "_transports", transports),
                patch.object(client_mod, "_request_with_retry", new_callable=AsyncMock) as rwr,
            ):
                await client_mod.request("a", "GET", "/v1/thing")
                inst.access_id, inst.access_key = "idA2", "keyA2"
                await client_mod.request("a", "GET", "/v1/thing")

            old, new = (c.args[0] for c in rwr.call_args_list)
            assert old is not new
            assert not old.is_closed
            assert old._transport is new._transport
            assert rwr.call_args_list[1].kwargs["auth"] == ("idA2", "keyA2")
        finally:
            for c in clients.values():
                await c.aclose()
            for t in transports.values():
                await t.aclose()


@pytest.mark.parametrize(
    ("proxy_variable", "url", "no_proxy", "pool_type"),
    [
        ("HTTP_PROXY", "http://api.example.invalid/api", "", "AsyncHTTPProxy"),
        ("HTTPS_PROXY", "https://api.example.invalid/api", "", "AsyncHTTPProxy"),
        ("ALL_PROXY", "https://api.example.invalid/api", "", "AsyncHTTPProxy"),
        ("HTTPS_PROXY", "https://api.example.invalid/api", ".example.invalid", "AsyncConnectionPool"),
    ],
)
async def test_shared_pool_honors_environment_proxy_routing_and_isolates_cookies(
    monkeypatch, proxy_variable, url, no_proxy, pool_type,
):
    from sumologic_mcp import client as client_mod

    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
        monkeypatch.delenv(name.lower(), raising=False)
    monkeypatch.setenv(proxy_variable, "http://proxy.invalid:8123")
    monkeypatch.setenv("NO_PROXY", no_proxy)
    monkeypatch.setattr(client_mod, "_clients", {})
    monkeypatch.setattr(client_mod, "_transports", {})
    observed = []

    async def dispatch(transport, request):
        observed.append((type(transport._pool).__name__, request.headers.get("cookie")))
        return httpx.Response(
            200, request=request, json={"ok": True},
            headers={"Set-Cookie": f"session={request.headers['X-Tenant']}; Path=/"},
        )

    monkeypatch.setattr(httpx.AsyncHTTPTransport, "handle_async_request", dispatch)
    try:
        a = client_mod._get_client(url, "alpha")
        b = client_mod._get_client(url, "beta")
        await a.get(url, headers={"X-Tenant": "alpha"})
        await b.get(url, headers={"X-Tenant": "beta"})
        await a.get(url, headers={"X-Tenant": "alpha"})
        assert observed == [(pool_type, None), (pool_type, None), (pool_type, "session=alpha")]
        assert a._transport is b._transport
        assert not a._transport._router.cookies
    finally:
        await client_mod.close_clients()


class TestRequestPacer:
    """Proactive per-tenant pacing: 4 requests/second (token bucket, burst of
    one second's allowance) and 10 in flight, per access key, per loop."""

    @staticmethod
    def _fake_time():
        state = {"now": 1000.0, "sleeps": []}

        def clock() -> float:
            return state["now"]

        async def sleep(seconds: float) -> None:
            state["sleeps"].append(round(seconds, 6))
            state["now"] += seconds

        return state, clock, sleep

    async def test_burst_then_steady_rate(self) -> None:
        from sumologic_mcp.client import RequestPacer

        state, clock, sleep = self._fake_time()
        pacer = RequestPacer(4, 10, clock=clock, sleep=sleep)
        for _ in range(4):  # one second's allowance passes without waiting
            async with pacer:
                pass
        assert state["sleeps"] == []
        for _ in range(4):  # then one token every 250ms
            async with pacer:
                pass
        assert state["sleeps"] == [0.25, 0.25, 0.25, 0.25]

    async def test_tokens_refill_with_elapsed_time(self) -> None:
        from sumologic_mcp.client import RequestPacer

        state, clock, sleep = self._fake_time()
        pacer = RequestPacer(4, 10, clock=clock, sleep=sleep)
        for _ in range(4):
            async with pacer:
                pass
        state["now"] += 0.5  # two tokens accrue
        for _ in range(2):
            async with pacer:
                pass
        assert state["sleeps"] == []
        async with pacer:
            pass
        assert state["sleeps"] == [0.25]

    async def test_in_flight_cap_blocks_the_extra_request(self) -> None:
        from sumologic_mcp.client import RequestPacer

        pacer = RequestPacer(0, 2)  # rate off, two slots
        release = asyncio.Event()
        entered = []

        async def hold(tag: str) -> None:
            async with pacer:
                entered.append(tag)
                await release.wait()

        tasks = [asyncio.create_task(hold(t)) for t in ("a", "b", "c")]
        await asyncio.sleep(0.01)
        assert sorted(entered) == ["a", "b"]  # third waits for a slot
        release.set()
        await asyncio.gather(*tasks)
        assert sorted(entered) == ["a", "b", "c"]

    async def test_slot_released_when_token_wait_is_cancelled(self) -> None:
        from sumologic_mcp.client import RequestPacer

        state, clock, _ = self._fake_time()
        never = asyncio.Event()

        async def hang(seconds: float) -> None:
            await never.wait()

        pacer = RequestPacer(4, 1, clock=clock, sleep=hang)
        for _ in range(4):
            async with pacer:
                pass
        waiter = asyncio.create_task(pacer.__aenter__())
        await asyncio.sleep(0.01)
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter
        assert pacer._slots is not None and pacer._slots._value == 1  # slot handed back

    async def test_one_pacer_per_tenant_per_loop(self) -> None:
        from sumologic_mcp import client as client_mod

        a1 = client_mod._get_pacer("idA")
        a2 = client_mod._get_pacer("idA")
        b = client_mod._get_pacer("idB")
        assert a1 is a2 and a1 is not b

        other_loop: dict = {}

        def run_elsewhere() -> None:
            async def probe() -> None:
                other_loop["pacer"] = client_mod._get_pacer("idA")
            asyncio.run(probe())

        t = threading.Thread(target=run_elsewhere)
        t.start()
        t.join()
        assert other_loop["pacer"] is not a1  # a different loop gets its own

    async def test_request_paces_by_access_id(self) -> None:
        from sumologic_mcp import client as client_mod

        inst = MagicMock(base_url="https://api.x.com/api", access_id="idA", access_key="keyA")
        registry = MagicMock()
        registry.get.return_value = inst
        clients: dict = {}
        transports: dict = {}
        try:
            with (
                patch.object(client_mod, "registry", registry),
                patch.object(client_mod, "_clients", clients),
                patch.object(client_mod, "_transports", transports),
                patch.object(client_mod, "_request_with_retry", new_callable=AsyncMock) as rwr,
            ):
                await client_mod.request("a", "GET", "/v1/thing")
            assert rwr.call_args.kwargs["pacer"] is client_mod._get_pacer("idA")
        finally:
            for c in clients.values():
                await c.aclose()
            for tr in transports.values():
                await tr.aclose()

    async def test_pacing_disabled_when_both_bounds_are_zero(self, monkeypatch) -> None:
        from sumologic_mcp import client as client_mod

        monkeypatch.setattr(client_mod, "REQUESTS_PER_SECOND", 0)
        monkeypatch.setattr(client_mod, "MAX_IN_FLIGHT", 0)
        assert client_mod._get_pacer("idA") is None

    async def test_retry_attempts_each_go_through_the_pacer(self) -> None:
        from sumologic_mcp.client import RequestPacer, _request_with_retry

        state, clock, sleep = self._fake_time()
        pacer = RequestPacer(4, 10, clock=clock, sleep=sleep)
        for _ in range(4):
            async with pacer:
                pass
        client = MagicMock()
        client.request = AsyncMock(side_effect=[
            _mock_response(502, text="bad gateway"), _mock_response(200, {"ok": True}),
        ])
        with patch("sumologic_mcp.client.asyncio.sleep", new_callable=AsyncMock):
            resp = await _request_with_retry(client, "GET", "http://x/y", pacer=pacer)
        assert resp.status_code == 200
        assert state["sleeps"] == [0.25, 0.25]  # both attempts took a token


class TestPerTenantCookieJars:
    """Sumo returns sticky session cookies on search-job calls. Two tenants on
    one base_url must never see each other's cookies: a shared jar would send
    tenant A's JSESSIONID on tenant B's requests (and overwrite A's)."""

    @staticmethod
    def _access_id(req: httpx.Request) -> str:
        import base64
        scheme, _, token = req.headers["authorization"].partition(" ")
        assert scheme == "Basic"
        return base64.b64decode(token).decode().split(":", 1)[0]

    async def test_a_b_a_sends_only_own_cookie(self, http) -> None:
        from sumologic_mcp import client as client_mod

        routes, observed = http

        def handler(req: httpx.Request) -> httpx.Response:
            who = self._access_id(req)
            return httpx.Response(
                200, json={},
                headers={"set-cookie": f"JSESSIONID={who}; Path=/"},
            )

        routes["handler"] = handler
        for name in ("a", "b", "a", "b"):
            await client_mod.request(name, "GET", "/v1/thing")

        sent = [(self._access_id(r), r.headers.get("cookie")) for r in observed]
        assert sent == [
            ("fake-a", None),               # first call: no cookie yet
            ("fake-b", None),               # B must not inherit A's cookie
            ("fake-a", "JSESSIONID=fake-a"),  # A gets A's cookie back, not B's
            ("fake-b", "JSESSIONID=fake-b"),
        ]


class TestRunSearchJobZeroRecordAggregation:
    """An aggregation that scanned messages but produced 0 records must return
    a clean empty result, not the raw HTTP 400 from the /messages fetch.

    Aggregate search jobs retain no raw messages (requiresRawMessages defaults
    to false), so the auto result-type fallback to /messages 400s with
    searchjob.raw.messages.not.available — reproduced live 2026-08-27.
    """

    @pytest.fixture
    def mock_http(self):
        with (
            patch("sumologic_mcp.client.request", new_callable=AsyncMock) as req,
            patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as req_json,
            patch("sumologic_mcp.client.SEARCH_POLL_INITIAL", 0),
        ):
            req.return_value = _mock_response(200, {"id": "job1"})
            yield req, req_json

    _RAW_NOT_AVAILABLE = RuntimeError(
        'HTTP 400 on GET /v1/search/jobs/job1/messages?limit=2&offset=0: '
        '{"status": 400, "code": "searchjob.raw.messages.not.available", '
        '"message": "requireRawMessages is false for this search job."}'
    )

    async def test_zero_record_aggregation_is_clean_empty(self, mock_http) -> None:
        from sumologic_mcp.client import run_search_job

        _, req_json = mock_http
        req_json.side_effect = [
            {"state": "DONE GATHERING RESULTS", "messageCount": 42, "recordCount": 0,
             "pendingErrors": [], "pendingWarnings": [],
             "usageDetails": {"dataScannedInBytes": 999}},
            self._RAW_NOT_AVAILABLE,
        ]

        result = await run_search_job(
            "test", "* | count by x | where _count < 0", "-1h", "now"
        )

        assert result["status"] == "complete"
        assert result["results"] == []
        assert result["total_results"] == 0
        assert result["returned_count"] == 0
        assert result["truncated"] is False
        assert "note" in result
        assert "0 records" in result["note"]

    async def test_explicit_messages_error_still_raises(self, mock_http) -> None:
        """With result_type explicitly "messages" the 400 must surface —
        only the auto fallback converts it to a clean empty result."""
        from sumologic_mcp.client import run_search_job

        _, req_json = mock_http
        req_json.side_effect = [
            {"state": "DONE GATHERING RESULTS", "messageCount": 5, "recordCount": 0,
             "pendingErrors": [], "pendingWarnings": [],
             "usageDetails": {"dataScannedInBytes": 1}},
            self._RAW_NOT_AVAILABLE,
        ]

        with pytest.raises(RuntimeError, match="raw.messages.not.available"):
            await run_search_job("test", "* | count", "-1h", "now", result_type="messages")

    async def test_other_fetch_errors_still_raise(self, mock_http) -> None:
        from sumologic_mcp.client import run_search_job

        _, req_json = mock_http
        req_json.side_effect = [
            {"state": "DONE GATHERING RESULTS", "messageCount": 5, "recordCount": 0,
             "pendingErrors": [], "pendingWarnings": [],
             "usageDetails": {"dataScannedInBytes": 1}},
            RuntimeError("HTTP 500 on GET /v1/search/jobs/job1/messages: boom"),
        ]

        with pytest.raises(RuntimeError, match="HTTP 500"):
            await run_search_job("test", "*", "-1h", "now")


class TestRunSearchJobPendingErrors:
    """Backend-reported query errors (pendingErrors) must never be silent.

    Sumo reports query-evaluation failures (e.g. an unknown function like
    toDate()) out-of-band: the job still reaches DONE GATHERING RESULTS with
    0 messages / 0 bytes scanned, and the only trace is pendingErrors in the
    poll body — reported once, then cleared on the next poll. Verified live
    on a production instance 2026-08-26.
    """

    @pytest.fixture
    def mock_http(self):
        with (
            patch("sumologic_mcp.client.request", new_callable=AsyncMock) as req,
            patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as req_json,
            patch("sumologic_mcp.client.SEARCH_POLL_INITIAL", 0),
        ):
            req.return_value = _mock_response(200, {"id": "job1"})
            yield req, req_json

    async def test_pending_error_with_zero_results_is_an_error(self, mock_http) -> None:
        from sumologic_mcp.client import run_search_job

        _, req_json = mock_http
        req_json.side_effect = [
            # Error reported on an early poll, cleared by the final one.
            {"state": "GATHERING RESULTS", "messageCount": 0, "recordCount": 0,
             "pendingErrors": ["No definition found for function toDate(Long). (520)"],
             "pendingWarnings": []},
            {"state": "DONE GATHERING RESULTS", "messageCount": 0, "recordCount": 0,
             "pendingErrors": [], "pendingWarnings": [],
             "usageDetails": {"dataScannedInBytes": 0}},
        ]

        result = await run_search_job("test", "* | toDate(_messagetime)", "-1h", "now")

        assert result["status"] == "error"
        assert "toDate(Long)" in result["message"]

    async def test_pending_error_with_results_becomes_warning(self, mock_http) -> None:
        from sumologic_mcp.client import run_search_job

        _, req_json = mock_http
        req_json.side_effect = [
            {"state": "DONE GATHERING RESULTS", "messageCount": 5, "recordCount": 2,
             "pendingErrors": ["shard evaluation error"], "pendingWarnings": [],
             "usageDetails": {"dataScannedInBytes": 123}},
            {"records": [{"map": {"a": "1"}}, {"map": {"a": "2"}}]},
        ]

        result = await run_search_job("test", "* | count by a", "-1h", "now")

        assert result["status"] == "complete"
        assert "shard evaluation error" in result["warning"]
        assert len(result["results"]) == 2

    async def test_pending_warnings_are_surfaced(self, mock_http) -> None:
        from sumologic_mcp.client import run_search_job

        _, req_json = mock_http
        req_json.side_effect = [
            {"state": "DONE GATHERING RESULTS", "messageCount": 1, "recordCount": 0,
             "pendingErrors": [], "pendingWarnings": ["approaching scan limit"],
             "usageDetails": {"dataScannedInBytes": 456}},
            {"messages": [{"map": {"_raw": "x"}}]},
        ]

        result = await run_search_job("test", "*", "-1h", "now")

        assert result["status"] == "complete"
        assert "approaching scan limit" in result["warning"]

    async def test_clean_job_has_no_warning(self, mock_http) -> None:
        from sumologic_mcp.client import run_search_job

        _, req_json = mock_http
        req_json.side_effect = [
            {"state": "DONE GATHERING RESULTS", "messageCount": 1, "recordCount": 0,
             "pendingErrors": [], "pendingWarnings": [],
             "usageDetails": {"dataScannedInBytes": 456}},
            {"messages": [{"map": {"_raw": "x"}}]},
        ]

        result = await run_search_job("test", "*", "-1h", "now")

        assert result["status"] == "complete"
        assert "warning" not in result


class TestRunSearchJobTimezone:
    """Relative from/to must be wall-clock readings in the job's timeZone.

    Sumo interprets from/to in ``timeZone``; computing them in UTC and sending
    America/Chicago searched 17:00–19:00 UTC for a 12:00–14:00 request
    (verified live on a production instance 2026-09-03).
    """

    async def test_relative_bounds_computed_in_job_zone(self) -> None:
        from datetime import datetime, timedelta
        from zoneinfo import ZoneInfo
        from sumologic_mcp.client import run_search_job

        with (
            patch("sumologic_mcp.client.request", new_callable=AsyncMock) as req,
            patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as req_json,
            patch("sumologic_mcp.client.SEARCH_POLL_INITIAL", 0),
        ):
            req.return_value = _mock_response(200, {"id": "job1"})
            req_json.return_value = {
                "state": "DONE GATHERING RESULTS", "messageCount": 0, "recordCount": 0,
            }
            await run_search_job("inst", "*", "-1h", "now", timezone="America/Chicago")

        body = req.call_args_list[0].kwargs["json"]
        assert body["timeZone"] == "America/Chicago"
        now_local = datetime.now(ZoneInfo("America/Chicago")).replace(tzinfo=None)
        frm = datetime.strptime(body["from"], "%Y-%m-%dT%H:%M:%S")
        to = datetime.strptime(body["to"], "%Y-%m-%dT%H:%M:%S")
        assert abs((now_local - to).total_seconds()) < 5
        assert abs((now_local - timedelta(hours=1) - frm).total_seconds()) < 5

    async def test_unresolvable_zone_fails_before_job_creation(self) -> None:
        from sumologic_mcp.client import run_search_job

        with patch("sumologic_mcp.client.request", new_callable=AsyncMock) as req:
            with pytest.raises(ValueError, match="IANA zone name"):
                await run_search_job("inst", "*", "-1h", "now", timezone="Not/AZone")
        req.assert_not_awaited()


class TestPaginateToken:
    """Token pagination stops on a null token, not on a short page."""

    async def test_short_page_with_token_keeps_going(self) -> None:
        from sumologic_mcp.client import paginate_token

        pages = [
            {"data": [{"id": 1}], "next": "t1"},
            {"data": [{"id": 2}], "next": "t2"},
            {"data": [{"id": 3}], "next": None},
        ]
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj:
            rj.side_effect = pages
            result = await paginate_token("inst", "/v1/things", items_key="data", page_size=50)
        assert [i["id"] for i in result.items] == [1, 2, 3]
        assert result.truncated is False
        assert rj.await_count == 3

    async def test_empty_page_with_advancing_token_continues(self) -> None:
        from sumologic_mcp.client import paginate_token

        pages = [
            {"data": [], "next": "t1"},          # filtered-out page, more behind it
            {"data": [{"id": 1}], "next": None},
        ]
        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj:
            rj.side_effect = pages
            result = await paginate_token("inst", "/v1/things", items_key="data")
        assert [i["id"] for i in result.items] == [1]
        assert result.truncated is False

    async def test_repeated_token_stops_and_flags_truncation(self) -> None:
        from sumologic_mcp.client import paginate_token

        with patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj:
            rj.side_effect = [
                {"data": [{"id": 1}], "next": "same"},
                {"data": [{"id": 2}], "next": "same"},  # server never advances
            ]
            result = await paginate_token("inst", "/v1/things", items_key="data")
        assert [i["id"] for i in result.items] == [1, 2]
        assert result.truncated is True
        assert rj.await_count == 2

    async def test_endless_empty_pages_stop_and_flag_truncation(self) -> None:
        from sumologic_mcp import client as client_mod
        from sumologic_mcp.client import paginate_token

        with (
            patch("sumologic_mcp.client.request_json", new_callable=AsyncMock) as rj,
            patch.object(client_mod, "_MAX_EMPTY_TOKEN_PAGES", 3),
        ):
            rj.side_effect = [{"data": [], "next": f"t{i}"} for i in range(10)]
            result = await paginate_token("inst", "/v1/things", items_key="data")
        assert result.items == [] and result.truncated is True
        assert rj.await_count == 3  # stops once 3 consecutive pages came back empty
