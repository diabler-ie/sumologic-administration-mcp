"""Cache query tools for selective retrieval of API results."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..cache import MAX_PROJECTED_RESPONSE_BYTES, cache
from ..util import format_response, tool_safe

logger = logging.getLogger(__name__)

# Characters that never appear in a real field name but always appear in
# unparsed JSON fragments (`'["id'`, `'"name"]'`).
_FIELD_JUNK_RE = re.compile(r'[\[\]{}"\']')


def _parse_fields(fields: str) -> list[str] | None:
    """Parse the ``fields`` argument into a list of field names.

    Accepts the comma-separated form (``"id,name,entity.value"``) and a JSON
    array of strings (``'["id", "name"]'``) — callers have guessed both
    shapes, and the JSON form previously comma-split into bracket/quote
    fragments that silently matched no field. Returns None for empty input.
    Raises ValueError on a JSON form that doesn't parse or entries carrying
    quote/bracket junk.
    """
    text = fields.strip()
    if not text:
        return None
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"fields looks like a JSON array but does not parse ({exc}). "
                f'Pass comma-separated names ("id,name") or a JSON array of '
                f"strings."
            ) from None
        if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
            raise ValueError("fields: JSON form must be an array of strings.")
        names = [x.strip() for x in parsed if x.strip()]
    else:
        names = [x.strip() for x in text.split(",") if x.strip()]
    junk = [n for n in names if _FIELD_JUNK_RE.search(n)]
    if junk:
        raise ValueError(
            f"fields entries {junk!r} contain quotes/brackets/braces — they "
            f"would match no field. Pass comma-separated names "
            f'("id,name,entity.value") or a JSON array of strings.'
        )
    return names or None


def _oversize_error(payload: dict[str, Any], item_count: int, offset: int) -> str | None:
    """Return an error envelope if serializing `payload` would exceed the cap.

    The cap exists because the MCP stdio transport crashes on oversized
    responses. We measure compact serialized size (no indent) — that's what
    actually crosses the wire after the JSON-RPC envelope wraps it.
    """
    size = len(json.dumps(payload, default=str))
    if size <= MAX_PROJECTED_RESPONSE_BYTES:
        return None

    if item_count == 0:
        return format_response(
            status="error",
            message=(
                f"Projected response is {size:,} bytes, exceeding the "
                f"{MAX_PROJECTED_RESPONSE_BYTES:,}-byte cap, but contains no items "
                f"— cannot suggest paging. Reduce `fields=` or filter scope."
            ),
            projected_size_bytes=size,
            max_response_bytes=MAX_PROJECTED_RESPONSE_BYTES,
        )

    avg = size / item_count
    rec_limit = max(1, int(MAX_PROJECTED_RESPONSE_BYTES * 0.9 / avg))
    return format_response(
        status="error",
        message=(
            f"Projected response is {size:,} bytes, exceeding the "
            f"{MAX_PROJECTED_RESPONSE_BYTES:,}-byte cap that prevents the MCP stdio "
            f"transport from crashing on oversized payloads. At ~{avg:.0f} bytes/item, "
            f"try `limit={rec_limit}, offset={offset}`. To shrink further, drop heavy "
            f"fields from the `fields=` projection (check the schema profile from the "
            f"original list call for per-field sizes)."
        ),
        projected_size_bytes=size,
        max_response_bytes=MAX_PROJECTED_RESPONSE_BYTES,
        avg_bytes_per_item=round(avg),
        recommended_limit=rec_limit,
        recommended_offset=offset,
    )


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    async def query_cached(
        cache_id: str,
        fields: str = "",
        filter: str = "",
        limit: int = 100,
        offset: int = 0,
    ) -> str:
        """[READ] Query cached API results with field selection and filtering.

        After calling any list_* tool, use the returned cache_id to selectively
        retrieve only the fields you need. This avoids loading large API responses
        into the context window. For cached listings, has_more refers to
        matches in this cache. A source warning or truncated flag still
        applies on the last page.

        Responses (and list_* profiles) also carry a `file` path: an on-disk
        JSON mirror of the full cached item set. Routing: use query_cached to
        pull specific items/fields into context; run CLI tools (jq/python)
        against `file` for aggregation, counts, distinct values, sorts, or
        cross-cache joins the filter grammar can't express — and after the
        in-memory cache has expired, since the file persists until OS temp
        cleanup. Do not read the raw file into context.

        Args:
            cache_id: One or more cache IDs returned by prior list_* calls.
                      Pass a single ID or comma-separated IDs to query multiple
                      caches at once with the same fields/filter/limit settings.
                      When multiple IDs are provided, results are returned keyed
                      by cache_id.
            fields: Field names to include (empty = all fields). Accepts a
                    comma-separated string or a JSON array of strings.
                    Dotted paths traverse nested objects and list indexes:
                    "entity.value", "recordSearchDetails.query", "allRecords.0.id".
                    Fields that match no returned item produce a warning.
                    Example: "readableId,name,status,resolution,entity.value"
            filter: JSON filter object for matching items; every key must
                    match (AND). Keys may be dotted paths. Grammar:
                    '{"resolution": "False Positive"}'        exact equality
                    '{"name": {"contains": "Initial Access"}}' case-insensitive substring
                    '{"name__icontains": "applocker"}'         dunder shorthand for the same
                    '{"name": {"regex": "^(Windows|AppLocker)"}}' re.search (prefix (?i) to ignore case)
                    '{"entity.value": "alice"}'                dotted path
                    Unknown operators, list values, and invalid regexes are
                    errors — never a silent 0-match. Wildcards are NOT
                    expanded: '*' in an equality value is a literal
                    asterisk (use contains/regex instead). There is no
                    "in" operator — match an ID set with regex
                    alternation: '{"id": {"regex": "^(id1|id2|id3)$"}}'.
            limit: Max items to return per cache. Default 100.
            offset: Skip first N matching items (for pagination). Default 0.
        """
        try:
            field_list = _parse_fields(fields)
        except ValueError as e:
            return format_response(status="error", message=str(e))
        try:
            filter_dict = json.loads(filter) if filter else None
            if filter_dict is not None and not isinstance(filter_dict, dict):
                return format_response(
                    status="error",
                    message=(
                        f"filter must be a JSON object, got "
                        f"{type(filter_dict).__name__}. Example: "
                        f'\'{{"name": {{"icontains": "applocker"}}}}\'.'
                    ),
                )

            cache_ids = [c.strip() for c in cache_id.split(",") if c.strip()]

            # Single cache_id — return flat result (backwards compatible)
            if len(cache_ids) == 1:
                result = cache.query(
                    cache_id=cache_ids[0],
                    fields=field_list,
                    filter_dict=filter_dict,
                    limit=limit,
                    offset=offset,
                )
                err = _oversize_error(result, len(result.get("items", [])), offset)
                if err is not None:
                    return err
                return json.dumps(result, default=str)

            # Multiple cache_ids — return results keyed by cache_id
            results: dict[str, Any] = {}
            errors: dict[str, str] = {}
            for cid in cache_ids:
                try:
                    results[cid] = cache.query(
                        cache_id=cid,
                        fields=field_list,
                        filter_dict=filter_dict,
                        limit=limit,
                        offset=offset,
                    )
                except KeyError as e:
                    errors[cid] = str(e.args[0] if e.args else e)

            envelope: dict[str, Any] = {
                "multi_cache": True,
                "total_caches": len(cache_ids),
                "succeeded": len(results),
                "failed": len(errors),
            }
            if results:
                envelope["results"] = results
            if errors:
                envelope["errors"] = errors
            total_items = sum(len(r.get("items", [])) for r in results.values())
            err = _oversize_error(envelope, total_items, offset)
            if err is not None:
                return err
            return json.dumps(envelope, default=str)
        except KeyError as e:
            return format_response(status="error", message=str(e.args[0] if e.args else e))
        except json.JSONDecodeError as e:
            # Must precede ValueError — JSONDecodeError subclasses it.
            return format_response(
                status="error",
                message=(
                    f"Invalid filter JSON: {e}. The filter must be a JSON "
                    f'object, e.g. \'{{"name": {{"icontains": "applocker"}}}}\' '
                    f"— see the filter arg docs for the full grammar."
                ),
            )
        except ValueError as e:
            return format_response(status="error", message=f"Invalid filter: {e}")

    @mcp.tool()
    @tool_safe
    async def list_caches() -> str:
        """[READ] List all active cache entries.

        Shows cache IDs, source labels, item counts, sizes, expiry times, and
        on-disk mirror file paths. Useful for finding cache_ids from previous
        list_* calls.
        """
        entries = cache.list_caches()
        if not entries:
            return format_response(data=[], message="No active cache entries.")
        return format_response(data=entries)
