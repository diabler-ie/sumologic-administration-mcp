"""In-memory response cache with schema profiling and selective retrieval.

This module is API-agnostic and can be reused across any MCP server that
wraps REST APIs returning large JSON payloads. The pattern:

1. list_* tool fetches data from API, calls cache.store() → gets cache_id
2. list_* tool calls cache.profile(cache_id) → returns lightweight schema
3. Agent reads schema, calls query_cached tool with desired fields
4. query_cached calls cache.query() → returns projected/filtered items
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .util import ensure_private_dir, env_int

if TYPE_CHECKING:
    from .client import PaginatedResult

logger = logging.getLogger(__name__)

# Override the on-disk mirror location (mainly for tests). Default is the
# OS temp dir — on macOS the per-user /var/folders/.../T (0700), on Linux /tmp.
CACHE_FILE_ENV = "SUMO_MCP_CACHE_DIR"

# Mirror retention knobs. Mirrors carry customer log/config data, so
# unbounded accumulation in the temp dir is both a disk and a data-retention
# problem (2026-08-28 review port from qualys-mcp) — the server sweeps its
# own mirror dir on every store and at startup. Mirrors still outlive the
# in-memory TTL by design (that is what makes them useful for CLI
# analysis); they just no longer outlive it indefinitely.
MIRROR_TTL_ENV = "SUMO_MCP_CACHE_MIRROR_TTL_SECONDS"
DEFAULT_MIRROR_TTL_SECONDS = 86_400  # 24 hours
MIRROR_CAP_ENV = "SUMO_MCP_CACHE_MIRROR_MAX_BYTES"
DEFAULT_MIRROR_MAX_BYTES = 1_000_000_000  # 1 GB total across all mirrors

# The store path sweeps at most this often; a fan-out that caches 37 results
# in one second must not stat the mirror directory 37 times. Explicit calls
# (server startup) always sweep.
SWEEP_MIN_INTERVAL_SECONDS = 60.0
_last_sweep = 0.0


def _maybe_sweep() -> None:
    """Sweep from the store path unless one ran within SWEEP_MIN_INTERVAL_SECONDS."""
    if time.monotonic() - _last_sweep >= SWEEP_MIN_INTERVAL_SECONDS:
        sweep_mirrors()


def sweep_mirrors() -> int:
    """Enforce mirror retention; returns the number of files removed.

    Two bounds, both env-tunable (0 disables the bound):

    - age: files older than ``SUMO_MCP_CACHE_MIRROR_TTL_SECONDS``
      (default 24h) are removed.
    - total size: while the directory exceeds
      ``SUMO_MCP_CACHE_MIRROR_MAX_BYTES`` (default 1 GB), the oldest
      files are removed.

    Files younger than ``MAX_LIVE_TTL`` — the longest TTL any entry can
    carry — are never removed: a live cache entry may still be pointing
    callers at them. Never raises (retention must not break the store
    path); failures are logged.
    """
    global _last_sweep
    _last_sweep = time.monotonic()
    removed = 0
    try:
        directory = cache_file_dir()
        configured_ttl = env_int(MIRROR_TTL_ENV, DEFAULT_MIRROR_TTL_SECONDS)
        # A configured age bound shorter than the longest live in-memory TTL
        # must not invalidate a file path still advertised by an active cache
        # entry. Zero deliberately disables age-based cleanup.
        ttl = max(configured_ttl, MAX_LIVE_TTL) if configured_ttl else 0
        cap = env_int(MIRROR_CAP_ENV, DEFAULT_MIRROR_MAX_BYTES)
        now = time.time()
        files: list[tuple[float, int, Path]] = []  # (mtime, size, path)
        with os.scandir(directory) as it:
            for entry in it:
                try:
                    if not entry.is_file(follow_symlinks=False):
                        continue
                    st = entry.stat(follow_symlinks=False)
                    files.append((st.st_mtime, st.st_size, Path(entry.path)))
                except OSError:
                    continue
        files.sort()  # oldest first

        remaining: list[tuple[float, int, Path]] = []
        for mtime, size, path in files:
            if ttl and now - mtime > ttl:
                try:
                    path.unlink()
                    removed += 1
                    continue
                except OSError as e:
                    logger.warning("Mirror sweep could not remove %s: %s", path, e)
            remaining.append((mtime, size, path))

        if cap:
            total = sum(size for _, size, _ in remaining)
            for mtime, size, path in remaining:
                if total <= cap:
                    break
                if now - mtime <= MAX_LIVE_TTL:
                    # Everything left is young enough that a live entry may
                    # reference it — stop rather than break active cache_ids.
                    logger.warning(
                        "Mirror dir still %.1fMB over the %.0fMB cap after the "
                        "sweep, but the remaining files are younger than the "
                        "cache TTL — leaving them",
                        (total - cap) / 1_000_000, cap / 1_000_000,
                    )
                    break
                try:
                    path.unlink()
                    removed += 1
                    total -= size
                except OSError as e:
                    logger.warning("Mirror sweep could not remove %s: %s", path, e)
        if removed:
            logger.info("Mirror sweep removed %d file(s)", removed)
    except Exception as e:  # noqa: BLE001 — retention must never break traffic
        logger.warning("Mirror sweep failed: %s", e)
    return removed


def cache_file_dir() -> Path:
    """Directory holding on-disk JSON mirrors of cache entries.

    Lives under the OS temp dir so the OS owns file cleanup (reboot wipe,
    plus platform temp maintenance) — the server never deletes mirrors,
    which is what lets them outlive the in-memory TTL. The private 0o700
    subdir matters on Linux, where the temp root is world-listable /tmp
    and mirror filenames embed instance names.
    """
    root = os.environ.get(CACHE_FILE_ENV) or tempfile.gettempdir()
    d = Path(root) / "sumologic-mcp-cache"
    # Creation + safety checks (0o700, symlink/ownership rejection) live in
    # util.ensure_private_dir — shared with approval.py's signal dir.
    ensure_private_dir(str(d))
    return d

# Operators accepted in dict-form filter criteria ({"field": {"contains": x}})
# and as dunder suffixes on filter keys ("field__contains"). Anything else is
# a hard error — an unrecognized operator used to be silently ignored, which
# made the filter match EVERYTHING while looking like it had been applied.
_FILTER_OPS = ("contains", "icontains", "regex")


def _split_dunder_op(key: str) -> tuple[str, str | None]:
    """Split ``"name__icontains"`` into ``("name", "icontains")``.

    Only recognized operator suffixes split; any other ``__`` stays part of
    the field path (so a literal field named ``a__b`` still resolves).
    """
    if "__" in key:
        base, _, op = key.rpartition("__")
        if base and op in _FILTER_OPS:
            return base, op
    return key, None


def _resolve_path(item: dict[str, Any], path: str) -> tuple[bool, Any]:
    """Resolve a field name or dotted path against an item.

    An exact top-level key wins (keys may themselves contain dots); otherwise
    each dot-separated segment traverses dicts by key and lists by integer
    index (``"entity.value"``, ``"allRecords.0.id"``). Returns
    ``(found, value)`` — found=False when any segment fails to resolve.
    """
    if path in item:
        return True, item[path]
    if "." not in path:
        return False, None
    current: Any = item
    for seg in path.split("."):
        if isinstance(current, dict) and seg in current:
            current = current[seg]
        elif isinstance(current, list):
            try:
                current = current[int(seg)]
            except (ValueError, IndexError):
                return False, None
        else:
            return False, None
    return True, current


DEFAULT_TTL = 600  # 10 minutes
# The longest TTL any store() caller may ask for. The mirror sweep protects
# files younger than this, so an entry can never outlive its on-disk mirror
# (background-search results sit in the cache for 30 min because collection
# is deferred by design; the sweep used to protect only DEFAULT_TTL).
MAX_LIVE_TTL = 1800  # 30 minutes
MAX_CACHE_BYTES = 100_000_000  # 100MB total
SAMPLE_SIZE = 20  # items to sample for schema profiling
HEAVY_FIELD_PLACEHOLDER_THRESHOLD = 500  # bytes — fields larger than this get placeholders in sample

# Cap on the raw (compact-JSON) size of a query_cached response. The MCP stdio
# transport crashes the server when a single stdout line exceeds an opaque
# ceiling on the client side; empirically that's ~8 MB serialized including
# the JSON-RPC envelope's escape overhead. 5 MB raw leaves comfortable margin.
MAX_PROJECTED_RESPONSE_BYTES = 5_000_000

# Result-size threshold above which search tools cache results instead of
# returning them inline. Measured on the serialization the tool actually
# emits (indent=2) — see exceeds_inline_budget / search_result_response.
CACHE_THRESHOLD_BYTES = 50_000  # 50KB


@dataclass
class CacheEntry:
    items: list[dict[str, Any]]
    source_label: str
    created_at: float
    ttl: int
    size_bytes: int
    truncated: bool = False
    file_path: str | None = None
    file_error: str | None = None
    warning: str | None = None

    @property
    def expired(self) -> bool:
        return time.time() - self.created_at > self.ttl


class ResponseCache:
    """In-memory cache for API responses with schema profiling and selective query."""

    def __init__(self) -> None:
        self._store: dict[str, CacheEntry] = {}

    def store(
        self, items: list[dict[str, Any]], source_label: str = "",
        ttl: int = DEFAULT_TTL, truncated: bool = False, *,
        warning: str | None = None, truncation_warning: str | None = None,
    ) -> str:
        """Cache a list of items and return a cache_id.

        Args:
            ttl: Seconds the entry stays queryable; at most ``MAX_LIVE_TTL``,
                 the bound the mirror sweep honours.
            truncated: True if the source listing may be incomplete.
            warning: Independent source warning, retained on subsequent reads.
            truncation_warning: Explanation when a result cap is not the cause.
        """
        if ttl > MAX_LIVE_TTL:
            raise ValueError(
                f"cache ttl {ttl}s exceeds MAX_LIVE_TTL ({MAX_LIVE_TTL}s); raise "
                f"MAX_LIVE_TTL so the mirror sweep keeps protecting live entries"
            )
        self._evict_expired()

        items = list(items)  # copy to avoid caller mutation corrupting cache
        cache_id = f"{source_label.replace(':', '_').replace(' ', '_')}_{uuid.uuid4().hex[:8]}"
        serialized = json.dumps(items, default=str)
        size_bytes = len(serialized)
        mirror_cap = env_int(MIRROR_CAP_ENV, DEFAULT_MIRROR_MAX_BYTES)
        if mirror_cap and size_bytes > mirror_cap:
            # A single result bigger than the whole mirror budget is not
            # written to disk at all — narrow the query instead of exhausting
            # the temp filesystem (2026-08-28 review port from qualys-mcp).
            file_path, file_error = None, (
                f"result is {size_bytes / 1_000_000:.1f}MB serialized — over "
                f"the {mirror_cap / 1_000_000:.0f}MB mirror disk budget "
                f"({MIRROR_CAP_ENV}); mirror not written"
            )
        else:
            file_path, file_error = self._write_mirror(cache_id, serialized)

        if size_bytes > MAX_CACHE_BYTES:
            # Refuse rather than "store anyway" — a single over-cap entry
            # defeats the memory bound the cap exists for (2026-08-27 review
            # finding, ported from qualys-mcp). The disk mirror was already
            # written above, so the data is not lost — point the caller at it.
            mirror_note = (
                f"the full result JSON was still mirrored to {file_path} — "
                f"analyze it with jq/python"
                if file_path
                else f"the disk mirror also failed ({file_error})"
            )
            raise ValueError(
                f"Result set is {size_bytes / 1_000_000:.1f}MB serialized — "
                f"over the {MAX_CACHE_BYTES / 1_000_000:.0f}MB in-memory cache "
                f"cap, refusing to hold it in memory. Narrow the query "
                f"(filters, fields, max_results); {mirror_note}."
            )

        # Evict oldest entries if we'd exceed the size cap
        self._evict_for_space(size_bytes)

        if truncated:
            reason = truncation_warning or (
                "The source listing was truncated. Increase max_results to request more items."
            )
            warning = f"{reason} | {warning}" if warning else reason

        self._store[cache_id] = CacheEntry(
            items=items,
            source_label=source_label,
            created_at=time.time(),
            ttl=ttl,
            size_bytes=size_bytes,
            truncated=truncated,
            warning=warning,
            file_path=file_path,
            file_error=file_error,
        )
        logger.info(
            "Cached %d items as %s (%.1fKB, ttl=%ds)",
            len(items), cache_id, size_bytes / 1024, ttl,
        )
        return cache_id

    @staticmethod
    def _write_mirror(cache_id: str, serialized: str) -> tuple[str | None, str | None]:
        """Write the serialized item list to an OS-temp file; return (path, error).

        The serialization cost is already paid by store()'s size accounting,
        so the mirror is one atomic write (tmp + replace, same idiom as the
        search-job status files — a concurrent jq never sees a half-written
        file). 0o600 is set at creation, before any data lands. Failure is
        non-fatal — the in-memory entry still works — but must be surfaced
        in the profile, never silent.
        """
        try:
            path = cache_file_dir() / (re.sub(r"[^A-Za-z0-9._-]", "_", cache_id) + ".json")
            tmp = path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                f.write(serialized)
            tmp.replace(path)
        except OSError as e:
            logger.warning("Failed to write cache mirror for %s: %s", cache_id, e)
            return None, str(e)
        # Retention runs from the store path (throttled) and at server
        # startup — the freshly written file is age 0 and thus never a
        # sweep candidate.
        _maybe_sweep()
        return str(path), None

    def profile(self, cache_id: str) -> dict[str, Any]:
        """Return a schema profile for cached items.

        The profile includes field names, types, average sizes, and presence
        rates — enough for the agent to decide which fields to request.
        """
        entry = self._get_entry(cache_id)
        items = entry.items
        sample_items = items[:SAMPLE_SIZE]

        schema = self._build_schema(sample_items)
        sample_item = self._build_sample(items[0], schema) if items else {}

        result = {
            "cache_id": cache_id,
            "source": entry.source_label,
            "item_count": len(items),
            "cached_size_bytes": entry.size_bytes,
            "expires_in_seconds": max(0, int(entry.ttl - (time.time() - entry.created_at))),
            "schema": schema,
            "sample": sample_item,
        }
        if entry.truncated:
            result["truncated"] = True
        if entry.warning:
            result["warning"] = entry.warning
        if entry.file_path:
            result["file"] = entry.file_path
            result["file_usage"] = (
                "On-disk JSON array of the full item set. Run CLI tools (jq/python) "
                "against it for aggregation, counts, distinct values, sorts, or joins "
                "the query_cached filter grammar can't express; keep using query_cached "
                "to pull specific items/fields into context. The file outlives the cache "
                "TTL. Do NOT read the raw file into context."
            )
        else:
            result["file_warning"] = (
                f"On-disk mirror could not be written ({entry.file_error}); "
                f"data is available via query_cached only."
            )
        return result

    def query(
        self,
        cache_id: str,
        fields: list[str] | None = None,
        filter_dict: dict[str, Any] | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        """Query cached items with field projection, filtering, and pagination.

        Args:
            cache_id: The cache ID from a prior store() call.
            fields: Field names to include. None = all fields. Dotted paths
                traverse nested objects and list indexes ("entity.value",
                "allRecords.0.id"); an exact top-level key containing a dot
                wins over traversal.
            filter_dict: Filter criteria — every key must match (AND).
                Supported grammar (keys may be dotted paths, same semantics
                as `fields`):
                - {"field": "value"} — exact equality; against a nested
                  object it matches on any of the object's values, against
                  an array it matches on membership.
                - {"field": {"contains": "sub"}} — case-insensitive
                  substring ("icontains" is an accepted alias).
                - {"field__icontains": "sub"} — dunder shorthand for the
                  same (also field__contains / field__regex).
                - {"field": {"regex": "^MATCH-S"}} — re.search,
                  case-sensitive; prefix (?i) for case-insensitive.
                Unknown operators, list values, and invalid regexes raise
                ValueError. '*' in an equality value is a literal asterisk,
                never a wildcard.
            limit: Max items to return.
            offset: Skip first N matching items.

        Returns:
            Dict with projected items and metadata. Includes a warning when
            a requested field matched no returned item, when a filter key
            resolved on no item, or when a zero-match equality value
            contains '*' — an input that silently did nothing must not
            look like a clean empty result.
        """
        if offset < 0 or limit < 1:
            # Negative values slice from the end — valid-looking but wrong
            # rows (2026-08-27 review finding, ported from qualys-mcp).
            raise ValueError(
                f"Invalid pagination: offset={offset}, limit={limit} — offset "
                f"must be >= 0 and limit >= 1."
            )
        entry = self._get_entry(cache_id)
        items = entry.items

        # Apply filters
        warnings: list[str] = []
        if filter_dict:
            items, warnings = self._apply_filters(items, filter_dict)

        total_matched = len(items)

        # Apply pagination
        items = items[offset:offset + limit]

        # Apply field projection
        unmatched: list[str] = []
        if fields:
            projected: list[dict[str, Any]] = []
            matched: set[str] = set()
            for item in items:
                out: dict[str, Any] = {}
                for f in fields:
                    found, value = _resolve_path(item, f)
                    if found:
                        out[f] = value
                        matched.add(f)
                projected.append(out)
            items = projected
            unmatched = [f for f in fields if f not in matched]

        result: dict[str, Any] = {
            "cache_id": cache_id,
            "total_matched": total_matched,
            "returned_count": len(items),
            "offset": offset,
            "limit": limit,
            "has_more": (offset + limit) < total_matched,
            "items": items,
        }
        if entry.file_path:
            result["file"] = entry.file_path
        if entry.truncated:
            result["truncated"] = True
        if entry.warning:
            warnings.insert(0, entry.warning)
        if unmatched and items:
            warnings.append(
                f"Requested field(s) {unmatched} matched no returned item. "
                f"Check the schema profile from the original list call for "
                f"available names; dotted paths traverse nested objects and "
                f'list indexes (e.g. "entity.value", "allRecords.0.id").'
            )
        if warnings:
            result["warning"] = " | ".join(warnings)
        return result

    def list_caches(self) -> list[dict[str, Any]]:
        """List all active (non-expired) cache entries."""
        self._evict_expired()
        return [
            {
                "cache_id": cid,
                "source": entry.source_label,
                "item_count": len(entry.items),
                "size_bytes": entry.size_bytes,
                "expires_in_seconds": max(0, int(entry.ttl - (time.time() - entry.created_at))),
                "file": entry.file_path,
            }
            for cid, entry in self._store.items()
        ]

    def _get_entry(self, cache_id: str) -> CacheEntry:
        """Retrieve a cache entry, raising if missing or expired."""
        entry = self._store.get(cache_id)
        if entry is None:
            raise KeyError(f"Cache entry '{cache_id}' not found. It may have expired or been evicted.")
        if entry.expired:
            del self._store[cache_id]
            raise KeyError(f"Cache entry '{cache_id}' has expired (TTL={entry.ttl}s). Re-run the list command.")
        return entry

    def _build_schema(self, sample_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Profile field types and sizes from a sample of items."""
        if not sample_items:
            return []

        field_stats: dict[str, dict[str, Any]] = {}
        n = len(sample_items)

        for item in sample_items:
            for key, value in item.items():
                if key not in field_stats:
                    field_stats[key] = {"sizes": [], "types": set(), "present": 0, "array_lengths": []}

                stats = field_stats[key]
                stats["present"] += 1
                stats["sizes"].append(len(json.dumps(value, default=str)))

                if value is None:
                    stats["types"].add("null")
                elif isinstance(value, bool):
                    stats["types"].add("boolean")
                elif isinstance(value, (int, float)):
                    stats["types"].add("number")
                elif isinstance(value, str):
                    stats["types"].add("string")
                elif isinstance(value, list):
                    stats["types"].add("array")
                    stats["array_lengths"].append(len(value))
                elif isinstance(value, dict):
                    stats["types"].add("object")

        schema = []
        for field_name, stats in field_stats.items():
            avg_size = sum(stats["sizes"]) / len(stats["sizes"]) if stats["sizes"] else 0
            presence_pct = round(stats["present"] / n * 100)

            entry: dict[str, Any] = {
                "field": field_name,
                "type": "/".join(sorted(stats["types"])) if stats["types"] else "unknown",
                "avg_size": round(avg_size),
                "presence": f"{presence_pct}%",
            }
            if stats["array_lengths"]:
                entry["avg_length"] = round(sum(stats["array_lengths"]) / len(stats["array_lengths"]))

            schema.append(entry)

        # Sort by avg_size descending so agent sees heaviest fields first
        schema.sort(key=lambda s: s["avg_size"], reverse=True)
        return schema

    def _build_sample(self, item: dict[str, Any], schema: list[dict[str, Any]]) -> dict[str, Any]:
        """Build a sample item with heavy fields replaced by size descriptions."""
        heavy_fields = {s["field"] for s in schema if s["avg_size"] > HEAVY_FIELD_PLACEHOLDER_THRESHOLD}
        sample: dict[str, Any] = {}

        for key, value in item.items():
            if key in heavy_fields:
                if isinstance(value, list):
                    avg_entry = next((s for s in schema if s["field"] == key), None)
                    avg_size = avg_entry["avg_size"] if avg_entry else "?"
                    sample[key] = f"[{len(value)} items, ~{avg_size} bytes avg total]"
                elif isinstance(value, dict):
                    sample[key] = f"{{object, ~{len(json.dumps(value, default=str))} bytes}}"
                elif isinstance(value, str):
                    sample[key] = value[:200] + "..." if len(value) > 200 else value
                else:
                    sample[key] = value
            else:
                sample[key] = value

        return sample

    @staticmethod
    def _compile_filters(filter_dict: dict[str, Any]) -> list[tuple[str, str, Any]]:
        """Normalize a filter dict into validated ``(path, op, operand)`` predicates.

        Raises ValueError on anything that cannot take effect — unknown
        operators, list/tuple values, non-string operands for string
        operators, invalid regexes. Before this validation existed, an
        unrecognized operator dict was silently skipped (filter matched
        everything) and a dunder key was treated as a literal field name
        (filter matched nothing).
        """
        grammar_hint = (
            'Supported filter grammar: {"field": "value"} (exact equality), '
            '{"field": {"contains"|"icontains"|"regex": "..."}}, or dunder '
            'keys ("field__icontains"). Keys may be dotted paths.'
        )
        predicates: list[tuple[str, str, Any]] = []
        for key, criteria in filter_dict.items():
            path, dunder_op = _split_dunder_op(key)
            if isinstance(criteria, dict):
                if dunder_op:
                    raise ValueError(
                        f"Filter key {key!r} combines a dunder operator with a "
                        f"criteria dict — use one or the other. {grammar_hint}"
                    )
                if not criteria:
                    raise ValueError(f"Empty criteria dict for filter key {key!r}. {grammar_hint}")
                for op, operand in criteria.items():
                    if op not in _FILTER_OPS:
                        raise ValueError(
                            f"Unknown filter operator {op!r} for field {key!r}. {grammar_hint}"
                        )
                    predicates.append((key, op, operand))
            elif isinstance(criteria, (list, tuple)):
                raise ValueError(
                    f"Filter value for {key!r} is a list — not supported. Filter "
                    f'on a single value, or use {{"{key}": {{"regex": "a|b"}}}} '
                    f"for alternatives. {grammar_hint}"
                )
            elif dunder_op:
                predicates.append((path, dunder_op, criteria))
            else:
                predicates.append((key, "eq", criteria))

        compiled: list[tuple[str, str, Any]] = []
        for path, op, operand in predicates:
            if op in _FILTER_OPS and not isinstance(operand, str):
                raise ValueError(
                    f"Operand for {op!r} on field {path!r} must be a string, "
                    f"got {type(operand).__name__}."
                )
            if op == "regex":
                try:
                    operand = re.compile(operand)
                except re.error as e:
                    raise ValueError(f"Invalid regex for field {path!r}: {e}") from e
            compiled.append((path, op, operand))
        return compiled

    @staticmethod
    def _matches(value: Any, op: str, operand: Any) -> bool:
        if op == "eq":
            # Nested-object equality matches on any of the dict's values
            # (e.g. {"status": "closed"} against status={"name": "closed"});
            # array fields match on membership ({"tags": "x"} against
            # tags=["x", "y"]) — a scalar never equals a list, so the old
            # strict compare silently matched nothing on every array field.
            if isinstance(value, dict):
                return operand in value.values()
            if isinstance(value, list):
                return operand in value
            return value == operand
        text = value if isinstance(value, str) else json.dumps(value, default=str)
        if op in ("contains", "icontains"):
            # contains has always been case-insensitive here; icontains is
            # an alias so the natural spelling of that intent also works.
            return operand.lower() in text.lower()
        if op == "regex":
            # Case-sensitive re.search; callers prefix (?i) to opt out.
            return operand.search(text) is not None
        raise AssertionError(f"unreachable op {op!r}")

    def _apply_filters(
        self, items: list[dict[str, Any]], filter_dict: dict[str, Any]
    ) -> tuple[list[dict[str, Any]], list[str]]:
        """Apply filter criteria to items; return (matching_items, warnings).

        Warnings flag filters that were applied but almost certainly did
        not mean what they matched: keys that resolved on no item, and
        zero-match equality values containing ``*`` (matched literally).
        """
        predicates = self._compile_filters(filter_dict)
        resolved: dict[str, int] = {path: 0 for path, _, _ in predicates}

        result = []
        for item in items:
            match = True
            for path, op, operand in predicates:
                # Resolve every path even after a miss — the resolved
                # counts feed the key-typo warning, which would otherwise
                # false-positive on predicates after the first failing one.
                found, value = _resolve_path(item, path)
                if found:
                    resolved[path] += 1
                if match and (not found or value is None or not self._matches(value, op, operand)):
                    match = False
            if match:
                result.append(item)

        warnings: list[str] = []
        if items:
            for path, count in resolved.items():
                if count == 0:
                    warnings.append(
                        f"filter key {path!r} resolved on none of the "
                        f"{len(items)} items scanned — check the schema "
                        f"profile from the original list call for available "
                        f"field names."
                    )
        if not result:
            for path, op, operand in predicates:
                if op == "eq" and isinstance(operand, str) and "*" in operand:
                    warnings.append(
                        f"equality filter on {path!r} matched 0 items and the "
                        f"value contains '*' — wildcards are NOT expanded "
                        f"(matched literally). Use "
                        f'{{"{path}": {{"icontains": "..."}}}} or '
                        f'{{"{path}": {{"regex": "..."}}}}.'
                    )
        return result, warnings

    def _evict_expired(self) -> None:
        """Remove all expired entries."""
        expired = [cid for cid, entry in self._store.items() if entry.expired]
        for cid in expired:
            logger.debug("Evicting expired cache entry: %s", cid)
            del self._store[cid]

    def _evict_for_space(self, needed_bytes: int) -> None:
        """Evict oldest entries until we have room for needed_bytes."""
        total = sum(e.size_bytes for e in self._store.values())
        if total + needed_bytes <= MAX_CACHE_BYTES:
            return

        # Sort by creation time, evict oldest first
        sorted_entries = sorted(self._store.items(), key=lambda x: x[1].created_at)
        for cid, entry in sorted_entries:
            if total + needed_bytes <= MAX_CACHE_BYTES:
                break
            total -= entry.size_bytes
            logger.info("Evicting cache entry %s (%.1fKB) to make room", cid, entry.size_bytes / 1024)
            del self._store[cid]


# Global singleton
cache = ResponseCache()


def exceeds_inline_budget(payload: Any) -> bool:
    """True if ``payload`` serialized the way tool responses are (indent=2)
    is over CACHE_THRESHOLD_BYTES.

    The measurement must match the emitted form: a 237-row aggregation was
    ~40KB compact but 80KB indented, and measuring compact let it through
    inline (2026-09-17 bug log).
    """
    return len(json.dumps(payload, indent=2, default=str)) > CACHE_THRESHOLD_BYTES


# Metadata keys of a run_search_job result echoed when its rows are cached.
_SEARCH_RESULT_META_KEYS = (
    "status", "query", "time_range", "message_count", "record_count",
    "total_results", "returned_count", "truncated", "elapsed_seconds",
    "scanned_bytes",
)


def search_result_response(
    result: dict[str, Any],
    source_label: str,
    ttl: int = DEFAULT_TTL,
) -> str:
    """Serialize a run_search_job result, caching its rows when the response
    would exceed CACHE_THRESHOLD_BYTES.

    Small results (and error envelopes, which carry no rows) are returned
    verbatim. Large ones are replaced by the job metadata plus a cache
    profile (schema + sample + cache_id) so the caller can pull fields
    selectively with query_cached instead of overflowing its context. The
    size, not the query type, decides — aggregation records and raw
    messages get the same treatment.
    """
    results_list = result.get("results") or []
    result_json = json.dumps(result, indent=2, default=str)
    if not results_list or len(result_json) <= CACHE_THRESHOLD_BYTES:
        return result_json
    cache_id = cache.store(results_list, source_label=source_label, ttl=ttl)
    profile = cache.profile(cache_id)
    cached_resp: dict[str, Any] = {k: result.get(k) for k in _SEARCH_RESULT_META_KEYS}
    cached_resp.update({
        "cached": True,
        "cache_id": profile["cache_id"],
        "cached_size_bytes": profile["cached_size_bytes"],
        "expires_in_seconds": profile["expires_in_seconds"],
        "schema": profile["schema"],
        "sample": profile["sample"],
        "note": (
            f"Results exceeded {CACHE_THRESHOLD_BYTES // 1000}KB and were cached. "
            "Use query_cached(cache_id, fields, filter) to retrieve specific fields."
        ),
    })
    if result.get("warning"):
        cached_resp["warning"] = result["warning"]
    return json.dumps(cached_resp, indent=2, default=str)


def store_paginated(
    result: PaginatedResult, source_label: str, *,
    items: list[dict[str, Any]] | None = None,
    extra: dict[str, Any] | None = None,
) -> str:
    """Carry source coverage through local filtering, even for zero matches."""
    return store_and_profile(
        result.items if items is None else items, source_label,
        truncated=result.truncated, truncation_warning=result.warning, extra=extra,
    )


def store_and_profile(
    items: list[dict[str, Any]],
    source_label: str,
    truncated: bool = False,
    extra: dict[str, Any] | None = None,
    *,
    truncation_warning: str | None = None,
) -> str:
    """Cache items, build a profile, and return a JSON-serialized response string.

    Collapses the repeated "store → profile → json.dumps" pattern used by list tools.
    Pass `extra` to merge additional fields (e.g. {"summary": {...}}, {"time_filter": {...}})
    into the profile before serialization.
    """
    # Merge independent warnings once, before caching. Keep the caller's
    # extra fields intact, including when one dict is shared across tenants.
    metadata = dict(extra or {})
    cache_id = cache.store(
        items, source_label=source_label, truncated=truncated,
        warning=metadata.pop("warning", None), truncation_warning=truncation_warning,
    )
    profile = cache.profile(cache_id)
    profile.update(metadata)
    return json.dumps(profile, indent=2, default=str)
