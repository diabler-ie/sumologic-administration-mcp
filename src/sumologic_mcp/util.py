"""Result truncation, formatting, and time parsing helpers."""

from __future__ import annotations

import functools
import json
import logging
import os
import re
import stat as stat_module
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone, tzinfo
from zoneinfo import ZoneInfo
from typing import Any, Callable

logger = logging.getLogger(__name__)


def env_int(name: str, default: int) -> int:
    """Read a non-negative integer env var, falling back (with a warning) on
    garbage. Used for size/retention knobs where a typoed value must not
    silently disable the limit — the warning names the variable and the
    default actually in effect."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
        if value < 0:
            raise ValueError
        return value
    except ValueError:
        logger.warning(
            "%s=%r is not a non-negative integer — using default %d",
            name, raw, default,
        )
        return default


def ensure_private_dir(path: str) -> None:
    """Create *path* as a private (0o700) directory and verify it is safe.

    Guards subdirectories of the world-writable temp root on shared hosts:
    refuses a path that is a symlink (a pre-planted link would redirect our
    writes into an attacker-chosen directory), is not a directory, or is
    owned by another user (their permissions, their read access). Raises
    OSError so callers' existing error handling surfaces it. Also tightens
    a pre-existing dir with looser permissions back to 0o700.
    """
    os.makedirs(path, mode=0o700, exist_ok=True)
    st = os.lstat(path)
    if stat_module.S_ISLNK(st.st_mode) or not stat_module.S_ISDIR(st.st_mode):
        raise OSError(f"Refusing to use {path!r}: it is a symlink or not a directory")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise OSError(f"Refusing to use {path!r}: owned by uid {st.st_uid}, not this user")
    os.chmod(path, 0o700)


_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9_.@:=-]+$")

# Characters that can never appear inside a single rule ID. Catching them
# client-side matters because Sumo's backend answers malformed ruleIds
# entries (e.g. '["THRESHOLD-S00097"]' passed through as one string) with
# an opaque INTERNAL_SERVER_ERROR 500 instead of a legible 400.
_ID_JUNK_RE = re.compile(r'[\[\]{}"\'\s]')


# ── Spurious-write-error classification ─────────────────────────────────
# Several Sumo write APIs return errors for writes that actually applied:
# user management (2026-07-15/16: DELETE 400 um1:unknown_error and PUT 500s
# that had all applied) and tuning-expression creates (the long-standing
# "TE create 5xx may have succeeded" flake). An error that doesn't prove
# the write was rejected warrants a read-back of actual state before being
# reported as a failure — see _reconcile_write_error in tools/users.py and
# the _reconcile_te_* helpers in tools/cse_rule_tuning.py.

_SPURIOUS_5XX_RE = re.compile(r"\bHTTP 5\d\d\b")
# Network-layer failures where the request may have reached the API even
# though no response came back (httpx exception reprs).
_NETWORK_UNCERTAIN_RE = re.compile(r"(?i)timeout|timed.?out|connect")


def error_warrants_verification(error: str, extra_markers: tuple[str, ...] = ()) -> bool:
    """True when an error string does not prove a write was rejected.

    5xx and network-layer errors never prove rejection. ``extra_markers``
    adds API-family-specific substrings known to accompany applied writes
    (e.g. ``"um1:unknown_error"`` for the user-management API). Explicit
    4xx validation errors stay failures — no marker, no verification.
    """
    return bool(
        _SPURIOUS_5XX_RE.search(error)
        or _NETWORK_UNCERTAIN_RE.search(error)
        or any(marker in error for marker in extra_markers)
    )


def enforce_strict_tool_args() -> None:
    """Make unknown tool arguments a hard validation error server-wide.

    FastMCP builds a pydantic model from each tool's signature; pydantic's
    default ``extra='ignore'`` silently drops arguments whose names match no
    parameter. A misnamed arg (``time_range`` instead of ``from_time``)
    therefore ran the query with defaults instead of erroring. Flipping the
    shared base-model config to ``extra='forbid'`` makes the server return a
    validation error naming the unknown argument.

    Must be called before any tool registers: per-tool arg models merge the
    base config at class-creation time, so later mutation would not apply.
    """
    from mcp.server.fastmcp.utilities.func_metadata import ArgModelBase

    ArgModelBase.model_config["extra"] = "forbid"


def parse_id_list(
    value: str,
    param: str = "rule_ids",
    example: str = "MATCH-S00402,THRESHOLD-U00012",
) -> list[str]:
    """Parse an ID-list argument into a clean list of ID strings.

    Accepts both the comma-separated form (``"MATCH-S00402,THRESHOLD-U00012"``)
    and a JSON array of strings (``'["MATCH-S00402"]'``) — callers have
    guessed both shapes across this tool surface, and the unparsed JSON form
    previously reached Sumo as a bracketed literal it 500s on. ``example``
    tailors the error-message hint to the caller's ID family.

    Returns [] for empty input. Raises ValueError when the JSON form doesn't
    parse or an entry contains characters that never appear in an ID.
    """
    text = value.strip()
    if not text:
        return []
    hint = f'Pass comma-separated IDs ("{example}") or a JSON array of strings.'
    if text.startswith("["):
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"{param} looks like a JSON array but does not parse ({exc}). {hint}"
            ) from None
        if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
            raise ValueError(f"{param}: JSON form must be an array of strings.")
        ids = [x.strip() for x in parsed if x.strip()]
    else:
        ids = [x.strip() for x in text.split(",") if x.strip()]
    junk = [i for i in ids if _ID_JUNK_RE.search(i)]
    if junk:
        raise ValueError(
            f"{param} entries {junk!r} contain characters that never appear in "
            f"an ID (brackets, braces, quotes, or whitespace). {hint}"
        )
    return ids


def parse_bool_arg(value: str, name: str) -> bool | None:
    """Parse a tri-state string boolean tool argument.

    ``""`` → None (keep current), ``"true"``/``"false"`` (any case,
    surrounding whitespace ignored) → bool. Anything else raises ValueError:
    the old ``value.lower() == "true"`` idiom turned ``"yes"``, ``"1"`` and
    ``"True "`` into a silent False — which deactivated users, disabled FERs
    and dropped partitions from default search (2026-09-03 review).
    """
    text = (value or "").strip().lower()
    if not text:
        return None
    if text == "true":
        return True
    if text == "false":
        return False
    raise ValueError(
        f'{name} must be "true", "false", or empty to keep the current value '
        f"— got {value!r}. Refusing to guess: a misspelt value used to be "
        f"applied as false."
    )


def safe_id(value: str, name: str = "id") -> str:
    """Validate that *value* is safe for interpolation into a URL path segment.

    Rejects ``/``, ``..``, backslashes, and control characters.
    Returns *value* unchanged if valid; raises ``ValueError`` otherwise.
    """
    if not value or not _SAFE_ID_RE.match(value) or ".." in value:
        raise ValueError(
            f"Invalid {name}: {value!r} — must be alphanumeric (plus . _ @ : = -), "
            f"no slashes, backslashes, or path traversal."
        )
    return value


_UTC_ALIASES = frozenset({"UTC", "Z", "GMT", "ETC/UTC", "ETC/GMT"})


def resolve_zone(tz: str) -> tzinfo:
    """Resolve an IANA zone name (or a UTC alias) to a tzinfo.

    Raises ValueError with guidance for anything zoneinfo cannot resolve —
    including bare abbreviations like "PST" that Sumo itself accepts in
    ``timeZone``. Only relative times need this (they are computed
    client-side); absolute ISO strings are passed through untouched and
    interpreted by Sumo in whatever zone the caller named.
    """
    key = (tz or "UTC").strip()
    if key.upper() in _UTC_ALIASES:
        return timezone.utc
    try:
        return ZoneInfo(key)
    except Exception:
        raise ValueError(
            f"timezone {tz!r} is not a resolvable IANA zone name (e.g. "
            f'"America/Chicago", "Europe/Berlin"). Relative times ("-1h", '
            f'"now") are computed client-side as wall-clock readings in that '
            f"zone, so it must resolve — use an IANA name, or pass absolute "
            f"ISO times, which Sumo interprets in the zone you give it."
        ) from None


def parse_time(value: str, tz: str = "UTC", *, anchor: datetime | None = None) -> str:
    """Parse relative or absolute time strings into ISO 8601 format.

    Accepts:
      - Relative: "-5m", "-1h", "-7d", "-2w", "now"
      - ISO 8601: "2026-04-01T00:00:00"
      - Pass-through for already valid formats

    The result is a NAIVE wall-clock string (no offset). Sumo interprets a
    search job's from/to in the job's ``timeZone``, so relative values are
    computed in ``tz`` and the caller must send that same zone as
    ``timeZone``. Computing them in UTC while sending a non-UTC zone shifted
    the window by the UTC offset — verified live 2026-09-03 on a production
    instance: 12:00–14:00 with America/Chicago searched 17:00–19:00 UTC.

    Raises ValueError for strings that look relative (leading "-") but
    don't parse — passing them through produces an opaque API 400 — and
    for relative values paired with a zone name zoneinfo cannot resolve.
    """
    if value == "now":
        return (anchor.astimezone(resolve_zone(tz)) if anchor else datetime.now(resolve_zone(tz))).strftime("%Y-%m-%dT%H:%M:%S")

    if value.startswith("-"):
        amount_str = value[1:-1]
        unit = value[-1]
        units = {
            "m": timedelta(minutes=1),
            "h": timedelta(hours=1),
            "d": timedelta(days=1),
            "w": timedelta(weeks=1),
        }
        try:
            amount = int(amount_str)
        except ValueError:
            amount = -1
        if amount < 0 or unit not in units:
            raise ValueError(
                f"Invalid relative time {value!r} — expected -<N><unit> with "
                f"unit one of m, h, d, w (e.g. \"-30m\", \"-1h\", \"-7d\")."
            )
        dt = (anchor.astimezone(resolve_zone(tz)) if anchor else datetime.now(resolve_zone(tz))) - amount * units[unit]
        return dt.strftime("%Y-%m-%dT%H:%M:%S")

    return value  # assume already ISO 8601


def format_response(
    status: str = "success",
    data: Any = None,
    message: str | None = None,
    **extra: Any,
) -> str:
    """Format a consistent JSON response string for tool output."""
    result: dict[str, Any] = {"status": status}
    if message:
        result["message"] = message
    if data is not None:
        result["data"] = data
    result.update(extra)
    return json.dumps(result, indent=2, default=str)


def write_tool(fn: Callable) -> Callable:
    """Mark a tool function as performing a write/mutating operation.

    Sets ``fn._is_write = True`` so ``@multi_instance`` can route the
    response envelope through its write-warning path without re-parsing the
    docstring. Apply this as the innermost decorator (closest to ``def``)
    so the attribute is set on the original function before other
    decorators wrap it.

    The ``[WRITE]`` marker should remain in the docstring for human and LLM
    readers; ``@multi_instance`` verifies the two agree at decoration time.
    """
    fn._is_write = True  # type: ignore[attr-defined]
    if not getattr(fn, "_write_policy", None):
        fn._write_policy = "approval"  # type: ignore[attr-defined]
    return fn


@dataclass(frozen=True)
class IdentityGuard:
    """One per-instance ID parameter and how to name what it resolves to."""
    param: str
    path: str  # template, e.g. "/sec/v1/match-lists/{match_list_id}"
    extract: Callable[[dict[str, Any]], Any]
    skip_values: tuple[str, ...] = ()
    many: bool = False


def identity_guard(
    param: str,
    path: str,
    extract: Callable[[dict[str, Any]], Any],
    *,
    skip_values: tuple[str, ...] = (),
    many: bool = False,
) -> Callable[[Callable], Callable]:
    """Guard a soft-tier fan-out that is addressed by a per-instance ID.

    Object IDs (tuning expressions, custom insights, dashboards, match
    lists, monitors, content, parsers, scheduled views ...) are assigned per
    instance, so ``instances=`` with a bare ID would mutate a DIFFERENT
    object in every org. Before such a fan-out runs, the object is resolved
    on every target via ``path`` and labelled with ``extract``; the fan-out
    is refused when any target lacks it or the labels disagree, and the
    per-target labels are shown in the confirmation preview so the user can
    see what the ID names everywhere. Enforced in phase one of
    ``@confirm_with_user`` and again by ``@multi_instance`` at execution
    (2026-09-03 external review). Apply inside ``@multi_instance``.
    Empty values and ``skip_values`` (e.g. "personal") are not checked.
    Set ``many=True`` when the argument is a comma-separated or JSON list
    of IDs; every member is resolved independently on every target.
    """
    def _deco(fn: Callable) -> Callable:
        guards = tuple(getattr(fn, "_identity_guards", ()))
        fn._identity_guards = guards + (  # type: ignore[attr-defined]
            IdentityGuard(param, path, extract, tuple(skip_values), many),
        )
        return fn
    return _deco


# Label extractors shared by the identity guards.
def label_name(d: dict[str, Any]) -> Any:
    return d.get("name")


def label_title(d: dict[str, Any]) -> Any:
    return d.get("title")


def label_cse_name(d: dict[str, Any]) -> Any:
    return (d.get("data", d) or {}).get("name")


def label_content_path(d: dict[str, Any]) -> Any:
    return d.get("path")


def label_view_index(d: dict[str, Any]) -> Any:
    return d.get("indexName")


def label_destination_name(d: dict[str, Any]) -> Any:
    return d.get("destinationName")


def label_match_list_item(d: dict[str, Any]) -> Any:
    x = d.get("data", d) or {}
    return f"{x.get('value')} in {x.get('listName')}"


def label_mapping(d: dict[str, Any]) -> Any:
    x = d.get("data", d) or {}
    return f"{x.get('name')} [{x.get('source', '?')}]"


def label_entity(d: dict[str, Any]) -> Any:
    x = d.get("data", d) or {}
    label = x.get("name") or x.get("value") or x.get("id")
    kind = x.get("entityType") or x.get("type")
    return f"{label} [{kind}]" if kind else label


def label_insight(d: dict[str, Any]) -> Any:
    x = d.get("data", d) or {}
    readable, name = x.get("readableId"), x.get("name")
    return f"{readable}: {name}" if readable and name else (readable or name)


def fanout_requires(
    *param_names: str, forbid: tuple[str, ...] = (),
) -> Callable[[Callable], Callable]:
    """Mark parameters that must be non-empty (``param_names``) or must be
    EMPTY (``forbid``) when a tool fans out.

    Per-instance IDs can name DIFFERENT objects in different orgs. Use this
    marker when fan-out must be driven by a portable key instead, or when an
    ID has no endpoint that can resolve its identity safely on every target.
    ``@multi_instance`` enforces it; ``@confirm_with_user`` checks it in phase
    one so the caller is told before confirming. Apply inside
    ``@multi_instance``, next to ``@write_tool``.
    """
    def _deco(fn: Callable) -> Callable:
        fn._fanout_requires = tuple(param_names)  # type: ignore[attr-defined]
        fn._fanout_forbids = tuple(forbid)  # type: ignore[attr-defined]
        return fn
    return _deco


def fanout_requires_message(tool_name: str, missing: list[str]) -> str:
    return (
        f"{tool_name} with instances= requires {missing}: the ID-shaped "
        f"arguments are per-instance (the same collector_id names a different "
        f"collector in every org), so a bare ID cannot be fanned out safely. "
        f"Pass {'/'.join(missing)} and each target resolves it by name, or "
        f"drop instances= and target one instance with the ID."
    )


def fanout_forbids_message(tool_name: str, present: list[str]) -> str:
    return (
        f"{tool_name} with instances= must not be given {present}: those IDs "
        f"are per-instance, so with a fleet of differing IDs some targets "
        f"would match and write while others fail — a partial execution. "
        f"Omit {'/'.join(present)} if that mode is supported without an ID, "
        f"or drop instances= and target one instance with the ID."
    )


def fanout_argument_problem(fn: Callable, kwargs: dict[str, Any]) -> str | None:
    """Return the fanout_requires / fanout_forbids error for a fan-out call,
    or None when the arguments are acceptable. Shared by the confirm gate
    (phase one) and the fan-out wrapper (execution)."""
    missing = [k for k in getattr(fn, "_fanout_requires", ()) if not kwargs.get(k)]
    if missing:
        return fanout_requires_message(fn.__name__, missing)
    present = [k for k in getattr(fn, "_fanout_forbids", ()) if kwargs.get(k)]
    if present:
        return fanout_forbids_message(fn.__name__, present)
    return None


def tool_safe(fn: Callable) -> Callable:
    """Catch unhandled exceptions in MCP tool handlers and return an error envelope.

    Replaces the boilerplate ``try: ... except Exception as e: return
    format_response(status="error", message=str(e))`` pattern that wraps
    most tool bodies. Uses ``logger.exception`` so stack traces survive in
    the file log — current handlers use ``logger.error`` and lose them.

    Stack order with the other decorators::

        @mcp.tool()
        @tool_safe
        @multi_instance
        async def my_tool(...): ...

    Inner try/excepts that produce specific error messages (e.g.
    ``json.JSONDecodeError``) or that handle flow-control (early
    validation returns) should stay in place — this only replaces the
    outer catch-all.
    """
    @functools.wraps(fn)
    async def wrapper(*args: Any, **kwargs: Any) -> str:
        try:
            if getattr(fn, "_is_write", False):
                from .actions import tool_invocation
                with tool_invocation(fn, args, kwargs):
                    return await fn(*args, **kwargs)
            return await fn(*args, **kwargs)
        except Exception as e:
            from .actions import sanitize_error
            import traceback
            logger.error("%s failed: %s", fn.__name__, sanitize_error(traceback.format_exc()))
            # str(KeyError("msg")) is "'msg'" — surface the message itself.
            message = e.args[0] if isinstance(e, KeyError) and e.args else str(e)
            return format_response(status="error", message=sanitize_error(message))
    setattr(wrapper, "_captures_write_context", True)
    return wrapper
