"""Async HTTP client for Sumo Logic REST API.

Handles authentication, rate limiting, retry, pagination, and
search job lifecycle.
"""

from __future__ import annotations

import asyncio
import logging
import time
import weakref
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any

import httpx


@dataclass
class PaginatedResult:
    """Incomplete listings set truncated even when the cause isn't a result cap."""
    items: list[dict[str, Any]]
    truncated: bool
    warning: str | None = None

from .config import Instance, registry, DEPLOYMENT_URLS, LEGACY_US1_URL
from .actions import current_invocation, request_instance
from .util import env_int

logger = logging.getLogger(__name__)

# One shared transport (connection pool) per base_url, and one client per
# (base_url, access_id) on top of it. httpx keeps the cookie jar on the
# client, not the transport: Sumo answers search-job calls with sticky
# session cookies, so tenants that shared one client also shared (and
# overwrote) each other's session cookies. Credentials are passed per
# request from the registry (see request()), never stored on the client —
# so credential rotation is still a no-op here: nothing gets closed, a new
# access_id simply gets a fresh client on the same pool, and mid-flight
# requests from other instances on the same base_url are never disturbed.
# (The old per-instance-client design aclosed the shared transport on
# rotation, force-closing pooled connections other instances were using.)
_transports: dict[str, httpx.AsyncBaseTransport] = {}
_clients: dict[tuple[str, str], httpx.AsyncClient] = {}

MAX_RETRIES = 3
MAX_RETRY_WAIT = 30
DEFAULT_TIMEOUT = 30.0

# Methods safe to auto-retry when the outcome of an already-sent request is
# unknown (gateway 502/503/504, read- or write-phase failure after bytes may
# have reached the server). POST is deliberately absent: Sumo has been
# observed committing a write while reporting a gateway error (a
# tuning-expression create that returned 500 had persisted), so retrying an
# ambiguous POST can duplicate the resource — rule, tuning expression,
# match-list item, access key. Non-idempotent requests are still retried on
# 429 and connect failures, where the server demonstrably never saw the
# request. (WriteTimeout counts as ambiguous too: async writes are buffered,
# so the full request can still be delivered after the client-side timeout.)
_IDEMPOTENT_METHODS = frozenset({"GET", "HEAD", "PUT", "DELETE", "OPTIONS"})
SEARCH_POLL_INITIAL = 2.0
SEARCH_POLL_BACKOFF = 5.0
SEARCH_POLL_BACKOFF_AFTER = 10.0  # switch to backoff interval after this many seconds

# Sumo limits requests to 4/s per user and concurrency to 10 per access key.
# Local pacing groups by access_id: keys belonging to the same user (and
# other processes using that user) still share the upstream rate allowance.
# A 37-instance fan-out, five concurrent CSE pages and a search-job poll loop can all hit one key at
# once, and before this the only defence was reacting to the 429s. Each
# access_id gets a token bucket (burst = one second's allowance) and an
# in-flight semaphore, created per running event loop because asyncio
# primitives bind to the loop that first awaits them (the server has one
# loop; tests and CLI helpers run their own). 0 disables a bound.
REQUESTS_PER_SECOND = env_int("SUMO_MCP_REQUESTS_PER_SECOND", 4)
MAX_IN_FLIGHT = env_int("SUMO_MCP_MAX_IN_FLIGHT", 10)


class RequestPacer:
    """Token bucket plus in-flight cap for one tenant on one event loop.

    ``async with pacer:`` waits for a token (FIFO: the bucket lock is held
    while sleeping, so waiters are served in order) and an in-flight slot,
    and releases the slot on exit. ``clock`` and ``sleep`` are injectable
    for tests.
    """

    def __init__(
        self,
        rate_per_second: float,
        max_in_flight: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._rate = float(rate_per_second)
        self._capacity = max(1.0, self._rate)
        self._tokens = self._capacity
        self._updated = clock()
        self._clock = clock
        self._sleep = sleep
        self._bucket_lock = asyncio.Lock()
        self._slots = asyncio.Semaphore(max_in_flight) if max_in_flight > 0 else None

    async def _take_token(self) -> None:
        if self._rate <= 0:
            return
        async with self._bucket_lock:
            now = self._clock()
            self._tokens = min(self._capacity, self._tokens + (now - self._updated) * self._rate)
            self._updated = now
            if self._tokens < 1.0:
                wait = (1.0 - self._tokens) / self._rate
                await self._sleep(wait)
                self._tokens = 1.0
                self._updated = self._clock()
            self._tokens -= 1.0

    async def __aenter__(self) -> "RequestPacer":
        if self._slots is not None:
            await self._slots.acquire()
        try:
            await self._take_token()
        except BaseException:
            if self._slots is not None:
                self._slots.release()
            raise
        return self

    async def __aexit__(self, *exc: object) -> None:
        if self._slots is not None:
            self._slots.release()


# {event loop: {access_id: pacer}} — weak on the loop so a short-lived
# loop takes its pacers with it.
_pacers: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[str, RequestPacer]]" = (
    weakref.WeakKeyDictionary()
)


def _get_pacer(access_id: str) -> RequestPacer | None:
    """The pacer for ``access_id`` on the running loop, or None when pacing is off."""
    if REQUESTS_PER_SECOND <= 0 and MAX_IN_FLIGHT <= 0:
        return None
    loop = asyncio.get_running_loop()
    per_loop = _pacers.get(loop)
    if per_loop is None:
        per_loop = _pacers[loop] = {}
    pacer = per_loop.get(access_id)
    if pacer is None:
        pacer = per_loop[access_id] = RequestPacer(REQUESTS_PER_SECOND, MAX_IN_FLIGHT)
    return pacer


class _RejectCookies(DefaultCookiePolicy):
    def set_ok(self, cookie: Any, request: Any) -> bool:
        return False


class _SharedTransport(httpx.AsyncBaseTransport):
    """Share HTTPX's routing and pools without sharing a tenant cookie jar.

    A default HTTPX client owns environment proxy / NO_PROXY routing. Send
    already-built tenant requests through its public streaming interface:
    send() does not merge client cookies or credentials into those requests.
    Reject response cookies here; the outer tenant client alone stores them.
    """

    def __init__(self) -> None:
        self._router = httpx.AsyncClient(
            cookies=CookieJar(policy=_RejectCookies()), timeout=DEFAULT_TIMEOUT,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        return await self._router.send(request, stream=True, auth=None, follow_redirects=False)

    async def aclose(self) -> None:
        await self._router.aclose()


def _get_transport(base_url: str) -> httpx.AsyncBaseTransport:
    """Get or create the shared connection pool for a base URL."""
    transport = _transports.get(base_url)
    if transport is None:
        transport = _SharedTransport()
        _transports[base_url] = transport
    return transport


def _get_client(base_url: str, access_id: str) -> httpx.AsyncClient:
    """Get or create the httpx client for one tenant on a base URL.

    Instances sharing the same base_url share one connection pool, so 37
    instances on api.sumologic.com reuse TCP connections instead of each
    maintaining a separate pool — but each access_id gets its own client,
    hence its own cookie jar, so one tenant's session cookies are never
    sent to another tenant's API calls. The client carries no credentials
    — request() passes the instance's auth per call.
    """
    key = (base_url, access_id)
    client = _clients.get(key)
    if client is None:
        client = httpx.AsyncClient(
            transport=_get_transport(base_url),
            timeout=DEFAULT_TIMEOUT,
            headers={"Accept": "application/json"},
        )
        _clients[key] = client
    return client


def ensure_success(resp: httpx.Response) -> httpx.Response:
    """Raise RuntimeError preserving the API error body if status >= 400.

    Use instead of ``resp.raise_for_status()`` in tool code: Sumo Logic puts
    the actionable reason (duplicate name, invalid expression, ...) in the
    response body, which ``raise_for_status`` discards.
    """
    if resp.status_code >= 400:
        raise RuntimeError(
            f"HTTP {resp.status_code} on {resp.request.method} "
            f"{resp.request.url.path}: {resp.text[:500]}"
        )
    return resp


async def _send(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    pacer: RequestPacer | None,
    **kwargs: Any,
) -> httpx.Response:
    if pacer is None:
        return await client.request(method, url, **kwargs)
    async with pacer:
        return await client.request(method, url, **kwargs)


async def _request_with_retry(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    max_retries: int = MAX_RETRIES,
    *,
    pacer: RequestPacer | None = None,
    **kwargs: Any,
) -> httpx.Response:
    """Make an HTTP request with retry on rate limit (429) and transient errors.

    Retry policy is method-aware (see _IDEMPOTENT_METHODS): 429 and
    connect failures retry for every method; gateway 502/503/504 and
    read/write-phase failures — where the request may already have been
    processed — retry only for idempotent methods, so an ambiguous POST
    surfaces to the caller instead of silently duplicating a write.

    Every attempt (not just the first) goes through ``pacer`` when one is
    given, so retries are paced like fresh requests.
    """
    idempotent = method.upper() in _IDEMPOTENT_METHODS
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            logger.debug("%s %s", method, url)
            response = await _send(client, method, url, pacer, **kwargs)
            logger.debug("%s %s -> %d (%d bytes)", method, url, response.status_code, len(response.content))
            if response.status_code == 429:
                if attempt >= max_retries:
                    # Out of retries — return the 429 so callers see the real
                    # status instead of a contextless RuntimeError.
                    return response
                try:
                    retry_after = int(response.headers.get("Retry-After", ""))
                except ValueError:
                    # Missing or HTTP-date format — fall back to exponential.
                    retry_after = 2 ** attempt
                wait = min(retry_after, MAX_RETRY_WAIT)
                logger.warning("Rate limited on %s %s, retrying in %ds (attempt %d/%d)", method, url, wait, attempt + 1, max_retries)
                await asyncio.sleep(wait)
                continue
            if response.status_code in (502, 503, 504) and attempt < max_retries:
                if not idempotent:
                    # The gateway answered, but whether Sumo processed the
                    # request is unknown — surface the status instead of
                    # risking a duplicate write.
                    logger.warning(
                        "Server error %d on %s %s — not retrying a non-idempotent "
                        "method (duplicate-write risk); the request MAY have been "
                        "processed. Verify server-side state before retrying.",
                        response.status_code, method, url,
                    )
                    return response
                wait = min(2 ** attempt, MAX_RETRY_WAIT)
                logger.warning("Server error %d on %s %s, retrying in %ds (attempt %d/%d)", response.status_code, method, url, wait, attempt + 1, max_retries)
                await asyncio.sleep(wait)
                continue
            return response
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout) as e:
            # Connect-phase failure: the request was never sent — safe to
            # retry regardless of method. ConnectTimeout and PoolTimeout
            # subclass httpx.TimeoutException, NOT ConnectError, so they must
            # be listed explicitly (they previously escaped on attempt one).
            last_exc = e
            wait = min(2 ** attempt, MAX_RETRY_WAIT)
            logger.warning("Transient error on %s %s: %s, retrying in %ds (attempt %d/%d)", method, url, e, wait, attempt + 1, max_retries)
            await asyncio.sleep(wait)
        except (httpx.ReadTimeout, httpx.WriteTimeout, httpx.ReadError, httpx.RemoteProtocolError) as e:
            # The request (or a buffered part of it) reached the wire and may
            # have been processed even though the response was lost. A write
            # timeout is NOT proof of non-delivery: async writes are buffered,
            # and the kernel can flush the full request after the client-side
            # timeout fires.
            if not idempotent:
                logger.error(
                    "Read failure on %s %s: %s — not retrying a non-idempotent "
                    "method (duplicate-write risk); the request MAY have been "
                    "processed. Verify server-side state before retrying.",
                    method, url, e,
                )
                raise
            last_exc = e
            wait = min(2 ** attempt, MAX_RETRY_WAIT)
            logger.warning("Transient error on %s %s: %s, retrying in %ds (attempt %d/%d)", method, url, e, wait, attempt + 1, max_retries)
            await asyncio.sleep(wait)
    logger.error("Request failed after %d retries: %s %s", max_retries, method, url)
    raise last_exc or RuntimeError("Request failed after retries")


async def request(
    instance_name: str,
    method: str,
    path: str,
    **kwargs: Any,
) -> httpx.Response:
    """Make an authenticated request to a Sumo Logic instance.

    Credentials come from the registry per call (or from the prepared
    invocation's pinned snapshot while a gated write executes); the
    connection pool, cookie jar and pacer are the tenant's shared ones.
    """
    inst = request_instance(instance_name, method) if current_invocation.get() else registry.get(instance_name)
    client = _get_client(inst.base_url, inst.access_id)
    url = f"{inst.base_url}{path}"
    return await _request_with_retry(
        client, method, url,
        pacer=_get_pacer(inst.access_id),
        auth=(inst.access_id, inst.access_key),
        **kwargs,
    )


async def request_json(
    instance_name: str,
    method: str,
    path: str,
    **kwargs: Any,
) -> dict[str, Any]:
    """Make a request and return parsed JSON."""
    resp = await request(instance_name, method, path, **kwargs)
    if resp.status_code in (401, 403):
        logger.error("Auth failure (HTTP %d) for instance %r on %s %s", resp.status_code, instance_name, method, path)
        raise RuntimeError(
            f"HTTP {resp.status_code} on {method} {path} — credentials for instance "
            f"'{instance_name}' appear invalid or expired. Re-register the instance "
            f"with valid credentials using register_instance."
        )
    if resp.status_code >= 400:
        logger.error("HTTP %d on %s %s: %s", resp.status_code, method, path, resp.text[:500])
        raise RuntimeError(f"HTTP {resp.status_code} on {method} {path}: {resp.text[:500]}")
    return resp.json()


async def paginate_offset(
    instance_name: str,
    method: str,
    path: str,
    items_key: str,
    page_size: int = 100,
    max_items: int | None = None,
    **kwargs: Any,
) -> PaginatedResult:
    """Paginate an endpoint that uses offset/limit style.

    Keeps fetching until fewer items than page_size are returned.
    Returns PaginatedResult with truncated=True if max_items cap was hit.
    """
    all_items: list[dict[str, Any]] = []
    offset = 0
    page = 0
    truncated = False
    while True:
        separator = "&" if "?" in path else "?"
        paginated_path = f"{path}{separator}limit={page_size}&offset={offset}"
        data = await request_json(instance_name, method, paginated_path, **kwargs)

        items = data.get(items_key, [])
        all_items.extend(items)
        page += 1
        logger.debug("paginate_offset %s page %d: got %d items (total %d)", path, page, len(items), len(all_items))

        if max_items and len(all_items) >= max_items:
            # Exactly max_items with a short final page is a complete set —
            # only an overflow, or a full page (more may follow), is truncation.
            truncated = len(all_items) > max_items or len(items) >= page_size
            all_items = all_items[:max_items]
            break
        if len(items) < page_size:
            break
        offset += page_size
    logger.info("paginate_offset %s complete: %d items in %d pages (truncated=%s)", path, len(all_items), page, truncated)
    return PaginatedResult(items=all_items, truncated=truncated)


CSE_PAGE_SIZE = 50
CSE_MAX_CONCURRENT_PAGES = 5


async def paginate_cse(
    instance_name: str,
    path: str,
    page_size: int = CSE_PAGE_SIZE,
    max_items: int | None = None,
    **kwargs: Any,
) -> PaginatedResult:
    """Paginate a CSE API endpoint with parallel page fetching.

    Fetches the first page to learn the total count, then fetches all
    remaining pages concurrently (capped at CSE_MAX_CONCURRENT_PAGES).

    CSE uses offset/limit with a total count in the response.
    Response envelope: {"data": {"objects": [...], "total": N}}
    A missing or contradictory total cannot establish absence. Preserve
    the bounded first page and mark it incomplete for every consumer.
    """
    separator = "&" if "?" in path else "?"
    sem = asyncio.Semaphore(CSE_MAX_CONCURRENT_PAGES)

    async def _fetch_page(offset: int) -> tuple[list[dict[str, Any]], Any]:
        p = f"{path}{separator}limit={page_size}&offset={offset}"
        async with sem:
            response = await request_json(instance_name, "GET", p, **kwargs)
        data = response.get("data") if isinstance(response, dict) else None
        if not isinstance(data, dict):
            raise ValueError(f"Invalid CSE response at offset {offset}: missing data.objects.")
        objects = data.get("objects")
        if not isinstance(objects, list) or not all(isinstance(obj, dict) for obj in objects):
            raise ValueError(
                f"Invalid CSE response at offset {offset}: expected a data.objects array of objects."
            )
        return objects, data.get("total")

    def _incomplete(items: list[dict[str, Any]], warning: str) -> PaginatedResult:
        if max_items and len(items) > max_items:
            items = items[:max_items]
            warning += f" The local limit also restricted the result to {max_items} items."
        return PaginatedResult(items, truncated=True, warning=warning)

    first_objects, total = await _fetch_page(0)
    # bool is an int subclass. A false total used to discard every returned row.
    if type(total) is not int or total < len(first_objects):
        return _incomplete(
            first_objects,
            "CSE data.total is missing, invalid or smaller than the returned page. "
            "Only the first page was read. Absence cannot be established.",
        )
    logger.debug("paginate_cse %s page 1: got %d items (total %d)", path, len(first_objects), total)

    target = min(total, max_items) if max_items else total

    if len(first_objects) >= target:
        items = first_objects[:target]
        truncated = total > target
        logger.info("paginate_cse %s complete: %d items in 1 page (truncated=%s)", path, len(items), truncated)
        return PaginatedResult(items=items, truncated=truncated)

    remaining_offsets = range(page_size, target, page_size)
    page_results = await asyncio.gather(*[_fetch_page(o) for o in remaining_offsets])

    all_items = list(first_objects)
    inconsistent = len(first_objects) != min(page_size, total)
    for offset, (page_items, page_total) in zip(remaining_offsets, page_results):
        if (
            len(page_items) != min(page_size, total - offset)
            or type(page_total) is not int or page_total != total
        ):
            inconsistent = True
        all_items.extend(page_items)

    if inconsistent:
        return _incomplete(
            all_items,
            f"CSE pages disagree with the initial data.total ({total}) or page size. "
            "The listing may be incomplete. Recheck before relying on absence.",
        )
    if len(all_items) > target:
        all_items = all_items[:target]
    truncated = total > target

    pages = 1 + len(remaining_offsets)
    logger.info("paginate_cse %s complete: %d items in %d pages (%d parallel) (truncated=%s)", path, len(all_items), pages, len(remaining_offsets), truncated)
    return PaginatedResult(items=all_items, truncated=truncated)


# Consecutive empty pages a token-paginated listing may return before we
# stop and flag truncation (guards a server that never nulls its token).
_MAX_EMPTY_TOKEN_PAGES = 20


async def paginate_token(
    instance_name: str,
    path: str,
    items_key: str,
    max_items: int = 1000,
    page_size: int = 100,
) -> PaginatedResult:
    """Paginate an endpoint that uses token-based pagination.

    The ``next`` field in responses carries the continuation token.
    Returns PaginatedResult with truncated=True if max_items cap was hit.
    """
    all_items: list[dict[str, Any]] = []
    token: str | None = None
    truncated = False
    seen_tokens: set[str] = set()
    empty_pages = 0

    while True:
        separator = "&" if "?" in path else "?"
        paginated_path = f"{path}{separator}limit={page_size}"
        if token:
            paginated_path += f"&token={token}"

        data = await request_json(instance_name, "GET", paginated_path)
        items = data.get(items_key, [])
        all_items.extend(items)

        if max_items and len(all_items) >= max_items:
            # Exactly max_items with a null next token is complete, not
            # truncated; an overflow or a live token means more exists.
            truncated = len(all_items) > max_items or bool(data.get("next"))
            all_items = all_items[:max_items]
            break

        # The spec's only end-of-pages signal is a null token. A short or
        # even empty page is NOT one (server-side filtering can yield an
        # empty page with more behind it), so keep going while the token
        # advances; a token the server already handed us would loop forever,
        # and a long run of empty pages is treated the same way — both are
        # reported as truncation rather than silently returning a partial set.
        token = data.get("next")
        if not token:
            break
        if token in seen_tokens:
            logger.warning("paginate_token %s: server repeated token %r — stopping", path, token)
            truncated = True
            break
        seen_tokens.add(token)
        empty_pages = empty_pages + 1 if not items else 0
        if empty_pages >= _MAX_EMPTY_TOKEN_PAGES:
            logger.warning(
                "paginate_token %s: %d consecutive empty pages with a live token — stopping",
                path, empty_pages,
            )
            truncated = True
            break

    return PaginatedResult(items=all_items, truncated=truncated)


async def validate_credentials(instance_name: str | Instance) -> bool:
    """Check if an instance's stored credentials are still valid.

    Makes a lightweight API call and returns True if the credentials work.
    """
    try:
        inst = instance_name if isinstance(instance_name, Instance) else registry.get(instance_name)
        async with httpx.AsyncClient(
            auth=(inst.access_id, inst.access_key),
            timeout=10.0,
            headers={"Accept": "application/json"},
        ) as client:
            resp = await client.get(f"{inst.base_url}/v1/account/accountOwner")
            return resp.status_code == 200
    except Exception as e:
        logger.warning("Credential validation failed: %s", type(e).__name__)
        return False


async def close_clients() -> None:
    """Close the main event loop's connection pools during server shutdown."""
    clients = list(_clients.values())
    transports = list(_transports.values())
    _clients.clear()
    _transports.clear()
    # Several clients share one transport; closing an already-closed pool
    # is a no-op in httpcore, so closing each client then each transport
    # is safe and catches transports no client was ever built on.
    await asyncio.gather(*(c.aclose() for c in clients))
    await asyncio.gather(*(t.aclose() for t in transports))


async def detect_base_url(access_id: str, access_key: str) -> tuple[str, str]:
    """Auto-detect the correct base URL for given credentials.

    Probes regional endpoints until one responds with 200.
    Returns (base_url, deployment_name).
    """
    logger.info("Auto-detecting deployment for access_id=%s...", access_id[:4] + "****")
    auth_failures: list[str] = []

    async with httpx.AsyncClient(
        auth=(access_id, access_key),
        timeout=10.0,
    ) as client:

        async def _probe(deployment: str, url: str) -> tuple[str, str] | None:
            try:
                logger.debug("Probing %s endpoint", deployment)
                resp = await client.get(f"{url}/v1/collectors?limit=1")
                if resp.status_code == 200:
                    logger.info("Detected deployment: %s", deployment)
                    return url, deployment
                if resp.status_code in (401, 403):
                    auth_failures.append(deployment)
                    logger.debug("Auth rejected by %s (HTTP %d)", deployment, resp.status_code)
            except httpx.HTTPError as e:
                logger.debug("Network error probing %s: %s", deployment, e)
            return None

        # Try legacy US1 first since it's most common
        result = await _probe("us1", LEGACY_US1_URL)
        if result:
            return result

        # Try each regional endpoint (us1 was already probed above)
        for deployment, url in DEPLOYMENT_URLS.items():
            if url == LEGACY_US1_URL:
                continue
            result = await _probe(deployment, url)
            if result:
                return result

    logger.error("Failed to detect deployment for access_id=%s...", access_id[:4] + "****")
    if auth_failures:
        regions = ", ".join(auth_failures)
        raise ValueError(
            f"Credentials were rejected by endpoint(s): {regions}. "
            f"Verify your access key is correct and has API access permissions."
        )
    raise ValueError(
        "Could not reach any Sumo Logic endpoint. "
        "Check network connectivity and verify your access ID is correct."
    )


async def run_search_job(
    instance_name: str,
    query: str,
    from_time: str,
    to_time: str,
    timezone: str = "UTC",
    timeout_seconds: int = 300,
    max_results: int = 500,
    result_type: str = "auto",
    progress: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a search job with full lifecycle management.

    Creates the job, polls until completion, fetches all results
    (paginating as needed), cleans up the job, and returns structured output.

    Args:
        instance_name: Registered instance name.
        query: Sumo Logic search query.
        from_time: Start time (relative like "-1h" or ISO 8601).
        to_time: End time (relative like "now" or ISO 8601).
        timezone: IANA zone the job's from/to are interpreted in (default
            UTC). Relative from/to are computed in this zone.
        timeout_seconds: Max time to wait for job completion.
        max_results: Max results to return.
        result_type: "messages", "records", or "auto" (detect from job status).
        progress: Optional caller-owned dict updated in place while the job
            runs (job_id, job_state, message_count, record_count,
            elapsed_seconds) so background-search callers can report live
            status between polls.

    Returns:
        Structured dict with status, results, counts, and metadata.
    """
    from .util import parse_time

    # Step 1: Create job
    # from/to are naive wall-clock strings that Sumo reads in timeZone, so
    # relative values must be computed in that same zone (see parse_time).
    body = {
        "query": query,
        "from": parse_time(from_time, timezone),
        "to": parse_time(to_time, timezone),
        "timeZone": timezone,
    }
    logger.info("Creating search job on %s: query=%r, from=%s, to=%s", instance_name, query[:120], body["from"], body["to"])
    resp = await request(instance_name, "POST", "/v1/search/jobs", json=body)
    ensure_success(resp)
    job_data = resp.json()
    job_id = job_data["id"]
    logger.info("Search job created: job_id=%s", job_id)
    if progress is not None:
        progress["job_id"] = job_id

    start_time = time.monotonic()
    status = "unknown"
    message_count = 0
    record_count = 0
    force_paused = False
    job_status: dict[str, Any] = {}
    # Sumo reports query-evaluation failures out-of-band: the job still
    # reaches DONE GATHERING RESULTS (0 messages, 0 bytes scanned) and the
    # only trace is pendingErrors/pendingWarnings in the status body —
    # reported once, then cleared, so they must be accumulated across polls.
    pending_errors: list[str] = []
    pending_warnings: list[str] = []

    try:
        # Step 2: Poll until done
        while True:
            elapsed = time.monotonic() - start_time
            if elapsed > timeout_seconds:
                logger.warning("Search job %s timed out after %ds", job_id, timeout_seconds)
                status = "timeout"
                break

            job_status = await request_json(
                instance_name, "GET", f"/v1/search/jobs/{job_id}"
            )
            state = job_status.get("state", "")
            message_count = job_status.get("messageCount", 0)
            record_count = job_status.get("recordCount", 0)
            for err in job_status.get("pendingErrors") or []:
                if err not in pending_errors:
                    pending_errors.append(err)
            for warn in job_status.get("pendingWarnings") or []:
                if warn not in pending_warnings:
                    pending_warnings.append(warn)
            logger.debug("Search job %s: state=%s, messages=%d, records=%d (%.1fs elapsed)", job_id, state, message_count, record_count, elapsed)
            if progress is not None:
                progress.update(
                    job_state=state,
                    message_count=message_count,
                    record_count=record_count,
                    elapsed_seconds=round(elapsed, 1),
                )

            if state == "DONE GATHERING RESULTS":
                status = "complete"
                logger.info("Search job %s complete: %d messages, %d records (%.1fs)", job_id, message_count, record_count, elapsed)
                break
            elif state == "FORCE PAUSED":
                status = "complete"
                force_paused = True
                logger.info("Search job %s force-paused: %d messages, %d records (%.1fs)", job_id, message_count, record_count, elapsed)
                break
            elif state == "CANCELLED":
                logger.warning("Search job %s was cancelled", job_id)
                return {
                    "status": "error",
                    "message": "Search job was cancelled",
                    "query": query,
                }

            # Adaptive polling interval
            poll_interval = (
                SEARCH_POLL_INITIAL
                if elapsed < SEARCH_POLL_BACKOFF_AFTER
                else SEARCH_POLL_BACKOFF
            )
            await asyncio.sleep(poll_interval)

        # Step 3: Determine result type and fetch
        auto_messages = False
        if result_type == "auto":
            if record_count > 0:
                result_type = "records"
            else:
                # Zero records is ambiguous: a raw-message query (fetch
                # messages) or an aggregation whose aggregate/filter matched
                # no rows. Aggregate jobs retain no raw messages
                # (requiresRawMessages defaults to false), so the messages
                # fetch 400s in the latter case — detected below and turned
                # into a clean empty result instead of an error.
                result_type = "messages"
                auto_messages = True

        total_count = record_count if result_type == "records" else message_count
        endpoint = f"/v1/search/jobs/{job_id}/{result_type}"
        logger.info("Fetching %s from job %s (total=%d, max=%d)", result_type, job_id, total_count, max_results)

        results: list[dict[str, Any]] = []
        fetch_limit = min(max_results, 10000)  # API max per page is 10000
        offset = 0
        zero_record_aggregation = False

        try:
            while len(results) < min(max_results, total_count):
                remaining = min(max_results, total_count) - len(results)
                page_limit = min(fetch_limit, remaining)
                resp = await request_json(
                    instance_name,
                    "GET",
                    f"{endpoint}?limit={page_limit}&offset={offset}",
                )

                page_items = resp.get(result_type, [])
                if not page_items:
                    break

                # Extract the map from each result item
                for item in page_items:
                    results.append(item.get("map", item))

                offset += len(page_items)
                if len(page_items) < page_limit:
                    break
        except RuntimeError as e:
            if auto_messages and "searchjob.raw.messages.not.available" in str(e):
                # Confirmed: the job was an aggregation that produced 0
                # records. This is the legitimate empty result, not an error.
                logger.info("Search job %s: aggregation produced 0 records (no raw messages retained)", job_id)
                zero_record_aggregation = True
                result_type = "records"
                total_count = 0
                results = []
            else:
                raise

        elapsed_seconds = round(time.monotonic() - start_time, 2)
        scanned_bytes = job_status.get("usageDetails", {}).get("dataScannedInBytes", 0)
        logger.info("Search job %s finished: returned %d/%d results in %.2fs (scanned %d bytes)", job_id, len(results), total_count, elapsed_seconds, scanned_bytes)

        # A job that "completed" with backend-reported errors and no results
        # did not actually run — e.g. an unknown function like toDate()
        # zero-scans with the only trace in pendingErrors. Fail loudly.
        if pending_errors and total_count == 0:
            return {
                "status": "error",
                "message": (
                    "The search job completed without scanning any data "
                    "because the backend rejected the query: "
                    + "; ".join(pending_errors)
                    + ". Sumo reports these errors out-of-band while the job "
                    "still 'completes' — commonly an unknown function or "
                    "operator (e.g. toDate() does not exist; use "
                    'formatDate(fromMillis(toLong(x)), "fmt")).'
                ),
                "query": query,
            }

        result = {
            "status": status,
            "query": query,
            "time_range": {"from": body["from"], "to": body["to"]},
            "message_count": message_count,
            "record_count": record_count,
            "total_results": total_count,
            "returned_count": len(results),
            "truncated": len(results) < total_count,
            "results": results,
            "elapsed_seconds": elapsed_seconds,
            "scanned_bytes": scanned_bytes,
        }
        if zero_record_aggregation:
            result["note"] = (
                "Aggregation query completed with 0 records — the aggregation "
                "or a trailing filter matched no rows. (Raw messages are not "
                "retained for aggregate search jobs, so none are returned; "
                "message_count reflects the raw messages scanned as input.)"
            )
        if status == "timeout":
            result["warning"] = (
                f"Results are PARTIAL — the client stopped waiting after "
                f"{timeout_seconds}s but the search job had not finished "
                f"gathering. Counts reflect only what was gathered before the "
                f"deadline; for aggregation queries (count by, sum, etc.) the "
                f"aggregate values themselves are undercounted, not just "
                f"missing rows. Narrow the time range or raise timeout_seconds "
                f"and re-run."
            )
        elif force_paused:
            result["warning"] = (
                "Results are PARTIAL — Sumo Logic force-paused this search "
                "job (scan limits) before it finished gathering. Counts and "
                "aggregate values reflect only the data scanned before the "
                "pause. Narrow the time range and re-run."
            )
        if pending_errors:
            # Errors alongside gathered results: surface without discarding.
            result["warning"] = (
                (result.get("warning", "") + " " if result.get("warning") else "")
                + "The backend reported query errors during this search — "
                "results may be incomplete: " + "; ".join(pending_errors)
            )
        if pending_warnings:
            result["warning"] = (
                (result.get("warning", "") + " " if result.get("warning") else "")
                + "Backend warnings: " + "; ".join(pending_warnings)
            )
        return result

    finally:
        # Step 4: Cleanup — always delete the job. Shielded so that a
        # cancelled tool call (CancelledError is not an Exception) still
        # releases the job slot — Sumo caps concurrent search jobs per org.
        cleanup = asyncio.ensure_future(
            request(instance_name, "DELETE", f"/v1/search/jobs/{job_id}")
        )
        try:
            await asyncio.shield(cleanup)
            logger.debug("Deleted search job %s", job_id)
        except asyncio.CancelledError:
            # The shielded delete keeps running in the background.
            raise
        except Exception:
            logger.warning("Failed to delete search job %s (best-effort cleanup)", job_id)
