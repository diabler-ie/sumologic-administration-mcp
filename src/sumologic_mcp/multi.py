"""Multi-instance fan-out support.

Two surfaces:

- ``@multi_instance`` decorator — adds an ``instances`` parameter to a READ
  tool so a single call can fan out across registered Sumo Logic instances in
  parallel. The first failure on any instance is reported alongside the
  successes; the consolidated envelope is keyed by instance name.
- ``multi_instance_write`` helper — for WRITE tools that route through Teams
  approval. Sends one approval card for the whole batch, then fans out the
  action across the target instances when (and only when) the approver grants
  it. Tool authors define ``apply_one(name)`` and pass it in.

Why two surfaces? Stacking ``@multi_instance`` over the old
``@with_approval`` decorator sent N approval cards instead of one. The helper
folds the approval gate and the fan-out into one path so that doesn't happen.
"""

from __future__ import annotations

import asyncio
import functools
import inspect
import json
import logging
from typing import Any, Awaitable, Callable

from .approval import submit_for_approval
from .client import ensure_success, request
from .config import registry
from .util import env_int, fanout_argument_problem, parse_id_list, safe_id

logger = logging.getLogger(__name__)

# Maximum concurrent instance calls (tune via env var). Floored at 1: a
# value of 0 built asyncio.Semaphore(0) and every fan-out hung forever.
_MAX_CONCURRENT = max(1, env_int("SUMO_MAX_CONCURRENT", 10))


def _resolve_instances(raw: str) -> list[str]:
    """Turn the ``instances`` parameter into a list of instance names.

    Accepts:
      - ``"all"`` → every registered CHILD instance. Parent (MSP umbrella)
        instances are excluded — include a parent by naming it explicitly.
      - Comma-separated names: ``"acme,globex,initech"``
    """
    raw = raw.strip()
    if raw.lower() == "all":
        from .actions import current_invocation
        invocation = current_invocation.get()
        names = [t.name for t in invocation.targets] if invocation else registry.list_child_names()
        if not names:
            raise ValueError("No child instances registered. Use register_instance first.")
        return names

    # Dedupe, order-preserving: "acme,acme" must not run the operation twice
    # while the name-keyed result envelope silently reports a single target.
    names = list(dict.fromkeys(n.strip() for n in raw.split(",") if n.strip()))
    if not names:
        raise ValueError(
            "instances parameter is empty. Pass comma-separated names or \"all\"."
        )
    # Validate each name exists
    for n in names:
        registry.get(n)  # raises ValueError with helpful message if missing
    return names


def _format_multi_response(
    results: dict[str, Any],
    errors: dict[str, str],
    is_write: bool,
) -> dict[str, Any]:
    """Build the consolidated multi-instance response envelope."""
    total = len(results) + len(errors)
    out: dict[str, Any] = {
        "multi_instance": True,
        "total_instances": total,
        "succeeded": len(results),
        "failed": len(errors),
    }
    if is_write:
        out["write_warning"] = (
            f"This WRITE operation was executed across {total} instance(s)"
        )
    if results:
        out["results"] = results
    if errors:
        out["errors"] = errors
    return out


async def multi_apply(
    target_names: list[str],
    op,
    *,
    is_write: bool = True,
    tool_name: str = "operation",
) -> dict[str, Any]:
    """Run ``op(instance_name)`` against each target instance under the standard semaphore.

    Returns the same envelope as ``_format_multi_response``. Per-instance
    exceptions are captured into the errors dict — partial success is the
    norm for fleet-wide operations.

    Used by single-approval-multi-instance write tools (toggle_rule_enabled,
    update_rule, override_rule, delete_rule) where the fan-out runs inside
    ``submit_for_approval``'s ``execute`` callback after one approval.
    """
    sem = asyncio.Semaphore(_MAX_CONCURRENT)

    async def _one(name: str) -> tuple[str, Any]:
        async with sem:
            try:
                result = await op(name)
            except Exception as e:
                logger.error("%s failed on %s: %s", tool_name, name, e)
                return (name, {"status": "error", "message": str(e)})
            # apply_one callables normally raise on failure, but some report
            # it by returning an error envelope — count those as failures too.
            if isinstance(result, dict) and result.get("status") == "error":
                msg = result.get("message") or json.dumps(result, default=str)
                logger.error("%s returned error envelope on %s: %s", tool_name, name, msg)
                return (name, {"status": "error", "message": msg})
            return (name, {"status": "success", "result": result})

    tasks = [asyncio.create_task(_one(n)) for n in target_names]
    raw = await asyncio.gather(*tasks)
    results = {n: r["result"] for n, r in raw if r["status"] == "success"}
    errors = {n: r["message"] for n, r in raw if r["status"] != "success"}
    return _format_multi_response(results, errors, is_write=is_write)


# Appended to every @multi_instance tool docstring so the injected parameter
# is documented where LLM callers actually read it (the tool description).
_INSTANCES_DOC = """

        instances: Optional. Comma-separated registered instance names, or
            "all" for every registered child instance. When set, the call
            fans out across those instances in parallel and `instance` may
            be omitted. Provide `instance` or `instances`."""


def multi_instance(fn):
    """Decorator that adds multi-instance fan-out to an async tool function.

    When the caller provides the ``instances`` parameter (comma-separated
    names or ``"all"``), the decorated function is executed against every
    listed instance in parallel.  Results are returned in a single
    consolidated JSON envelope keyed by instance name.

    When ``instances`` is empty (the default), the function is called
    once with the single ``instance`` parameter — fully backwards compatible.
    """
    is_write = getattr(fn, "_is_write", False)
    has_identity_guards = bool(getattr(fn, "_identity_guards", ()))
    has_marker = "[WRITE]" in (fn.__doc__ or "")
    if is_write != has_marker:
        raise RuntimeError(
            f"{fn.__qualname__}: @write_tool decorator and [WRITE] docstring marker "
            f"must agree. Got @write_tool={is_write}, docstring [WRITE]={has_marker}. "
            f"Apply @write_tool (from util) as the innermost decorator and keep "
            f"[WRITE] at the start of the docstring, or remove both."
        )

    @functools.wraps(fn)
    async def wrapper(
        *args,
        instances: str = "",
        _approved_identity_preview: dict[str, Any] | None = None,
        **kwargs,
    ):
        # ── Single-instance path (backwards compatible) ──
        if not instances:
            if not args and not kwargs.get("instance"):
                raise ValueError(
                    'No target instance(s) given. Pass instance="<name>" to run '
                    'on one instance, or instances="name1,name2" / "all" to fan '
                    "out across several."
                )
            return await fn(*args, **kwargs)

        # ── Multi-instance path ──
        problem = fanout_argument_problem(fn, kwargs)
        if problem:
            raise ValueError(problem)
        target_names = _resolve_instances(instances)
        if has_identity_guards:
            # Per-instance IDs: refuse unless the ID names the same object
            # on every target (see util.identity_guard).
            actual_preview = await enforce_identity_guards(fn, kwargs, target_names)
            if (
                _approved_identity_preview is not None
                and actual_preview != _approved_identity_preview
            ):
                raise ValueError(
                    f"{fn.__name__}: identity changed after confirmation — "
                    f"approved {_approved_identity_preview}, now "
                    f"{actual_preview}. Nothing was executed; request a new "
                    f"confirmation for the current targets."
                )
        # Remove single 'instance' kwarg — we supply it per-call
        kwargs.pop("instance", None)

        sem = asyncio.Semaphore(_MAX_CONCURRENT)

        async def _call_one(name: str) -> tuple[str, str | Exception]:
            async with sem:
                try:
                    result = await fn(*args, instance=name, **kwargs)
                    return (name, result)
                except Exception as exc:
                    return (name, exc)

        tasks = [asyncio.create_task(_call_one(n)) for n in target_names]
        raw_results = await asyncio.gather(*tasks)

        results: dict[str, Any] = {}
        errors: dict[str, str] = {}

        for name, outcome in raw_results:
            if isinstance(outcome, Exception):
                errors[name] = str(outcome)
            elif outcome is None:
                errors[name] = "Tool returned no result"
            else:
                # Try to parse JSON so the envelope is a clean nested object
                try:
                    parsed = json.loads(outcome)
                except (json.JSONDecodeError, TypeError):
                    results[name] = outcome
                    continue
                # Tools report many failures by RETURNING an error envelope
                # rather than raising (validation returns, explicit >=400
                # branches). Those must count as failures — an all-error
                # fan-out used to report "succeeded: N, failed: 0".
                if isinstance(parsed, dict) and parsed.get("status") == "error":
                    errors[name] = parsed.get("message") or json.dumps(parsed, default=str)
                else:
                    results[name] = parsed

        return json.dumps(
            _format_multi_response(results, errors, is_write),
            indent=2,
            default=str,
        )

    # ── Rewrite the wrapper's signature so FastMCP exposes ``instances`` ──
    # ``instance`` becomes optional: requiring it alongside ``instances`` made
    # pure fan-out calls (``instances="all"`` with no ``instance``) fail
    # pydantic validation with "instance: Field required". Every parameter is
    # converted to KEYWORD_ONLY — MCP callers always pass named arguments, and
    # keyword-only is the only kind that lets ``instance`` take a default while
    # later parameters (``get_insight(instance, insight_id)``) stay required.
    # The wrapper rejects calls that provide neither instance nor instances.
    original_sig = inspect.signature(fn)
    params = []
    for p in original_sig.parameters.values():
        if p.name == "instance":
            p = p.replace(default="", kind=inspect.Parameter.KEYWORD_ONLY)
        else:
            p = p.replace(kind=inspect.Parameter.KEYWORD_ONLY)
        params.append(p)
    params.append(
        inspect.Parameter(
            "instances",
            inspect.Parameter.KEYWORD_ONLY,
            default="",
            annotation=str,
        )
    )
    # FastMCP introspects __signature__ to expose the wrapper's params; the
    # attribute is dynamic so pyright can't see it. Set via setattr to keep
    # the static checker quiet.
    setattr(wrapper, "__signature__", original_sig.replace(parameters=params))

    wrapper.__doc__ = (fn.__doc__ or "") + _INSTANCES_DOC

    return wrapper


def _resolve_targets(instance: str, instances: str) -> list[str]:
    """Resolve the (instance, instances) pair into the list of target names.

    Mirrors the precedence used by ``@multi_instance``: when ``instances`` is
    set it wins; otherwise the single ``instance`` is the only target.
    """
    if instances:
        return _resolve_instances(instances)
    return [instance]


# ── Identity capture / re-verification for ID-addressed WRITE tools ─────────
# TOCTOU rule (CLAUDE.md): object IDs are assigned per instance, so a fan-out
# by bare ID can hit a different object on every target, and approval is
# human-paced, so the object can change while the card waits. Tools resolve
# what the ID names on EVERY target before the card (so the approver sees
# names) and re-check immediately before each mutation. delete_collector /
# partitions / scheduled views / delete_rule hand-rolled this; these helpers
# make it a one-liner for the rest (2026-09-03 review).


# Cap on (object ids x target instances) resolved for ONE approval card by
# the batch tools: bounds the pre-flight identity capture and keeps the
# card's listing reviewable by a human.
MAX_IDENTITY_LOOKUPS = 300


def label_fetcher(
    path: str, extract: Callable[[dict[str, Any]], Any],
) -> Callable[[str], Awaitable[str | None]]:
    """Build a ``fetch_label(target)`` coroutine: GET ``path`` on the target
    and return ``extract(body)`` as a string, or None when the object does
    not exist there (HTTP 404). Other HTTP errors raise via ensure_success."""

    async def _fetch(target: str) -> str | None:
        resp = await request(target, "GET", path)
        if resp.status_code == 404:
            return None
        ensure_success(resp)
        label = extract(resp.json())
        return "" if label is None else str(label)

    return _fetch


async def capture_identities(
    target_names: list[str],
    fetch_label: Callable[[str], Awaitable[str | None]],
    *,
    what: str,
    must_agree: bool = False,
) -> tuple[dict[str, str], str | None]:
    """Resolve what an ID names on every target BEFORE the approval card.

    Returns ``(labels, None)`` on success, or ``({}, error)`` when any
    target could not be resolved (missing object, HTTP/auth failure) — the
    tool returns that error envelope and sends NO card, because a card that
    cannot name what it authorizes is not reviewable.

    With ``must_agree`` the labels must also be identical across targets:
    a bare ID that names different objects in different orgs is the
    non-portable-ID trap, and refusing the fan-out beats asking an approver
    to notice it in a list of names.
    """
    sem = asyncio.Semaphore(_MAX_CONCURRENT)

    async def _one(target: str) -> tuple[str, str | None, str | None]:
        async with sem:
            try:
                return target, await fetch_label(target), None
            except Exception as e:  # noqa: BLE001 — reported to the caller
                return target, None, str(e)

    results = await asyncio.gather(*[_one(t) for t in target_names])
    labels: dict[str, str] = {}
    problems: list[str] = []
    for target, label, err in results:
        if err is not None:
            problems.append(f"'{target}': {err}")
        elif label is None:
            problems.append(f"'{target}': {what} not found")
        else:
            labels[target] = label
    if problems:
        return {}, (
            f"Pre-flight identity check failed for {what} on "
            f"{'; '.join(problems)}. IDs are per-instance, so the approval "
            f"card must name what the ID resolves to on every target — "
            f"refusing to send a card. Look the object up by name on each "
            f"instance and retry."
        )
    if must_agree and len(set(labels.values())) > 1:
        return {}, (
            f"{what} names DIFFERENT objects across the targets — {labels}. "
            f"IDs are assigned per instance; refusing the fan-out. Run per "
            f"instance with each instance's own ID (look it up by name), or "
            f"narrow instances= to the targets where the ID names the "
            f"intended object."
        )
    return labels, None


async def verify_identity(
    target: str,
    fetch_label: Callable[[str], Awaitable[str | None]],
    expected: str,
    *,
    what: str,
    tool_name: str,
    vanished_is_noop: bool = False,
) -> dict[str, Any] | None:
    """Re-check an object's identity immediately before mutating it.

    Returns None when execution may proceed. A target that vanished since
    the card returns a reported no-op result when ``vanished_is_noop`` (the
    delete case: the intended end state already holds) and raises
    otherwise. Any other drift raises the standard "NOT executed — re-run
    for a fresh card" error, which lands in the per-instance errors map.
    """
    actual = await fetch_label(target)
    if actual is None:
        if vanished_is_noop:
            return {
                "status": "success",
                "message": (
                    f"{what} no longer exists on '{target}' — removed between "
                    f"approval and execution; nothing done."
                ),
            }
        raise RuntimeError(
            f"NOT executed on '{target}': {what} no longer exists — it "
            f"vanished between approval and execution. Re-run {tool_name} "
            f"for a fresh card."
        )
    if actual != expected:
        raise RuntimeError(
            f"NOT executed on '{target}': {what} is now {actual!r} but the "
            f"approval card said {expected!r} — the ID names something else "
            f"here, or the object changed while the card sat waiting. Re-run "
            f"{tool_name} for a fresh card."
        )
    return None


async def enforce_identity_guards(
    fn: Callable, kwargs: dict[str, Any], target_names: list[str],
) -> dict[str, Any]:
    """Run a tool's ``@identity_guard`` specs against the fan-out targets.

    For each guarded ID argument that is set: resolve the object on every
    target and label it. Raise ValueError when any target lacks it or the
    labels disagree (the ID names different things in different orgs).
    Returns ``{param: {target: label}}`` for scalar IDs. A ``many=True``
    guard returns ``{param: {id: {target: label}}}``.
    """
    previews: dict[str, Any] = {}
    for spec in getattr(fn, "_identity_guards", ()):
        value = kwargs.get(spec.param)
        if value in (None, "", 0) or str(value) in spec.skip_values:
            continue
        values = (
            list(dict.fromkeys(parse_id_list(str(value), param=spec.param)))
            if spec.many else [str(value)]
        )
        if not values:
            continue
        many_preview: dict[str, dict[str, str]] = {}
        for item_id in values:
            safe_id(item_id, spec.param)  # never interpolate junk into the path
            path = spec.path.replace("{" + spec.param + "}", item_id)
            fetch = label_fetcher(path, spec.extract)
            labels, err = await capture_identities(
                target_names, fetch, what=f"{spec.param}={item_id}",
                must_agree=True,
            )
            if err:
                raise ValueError(f"{fn.__name__}: {err}")
            many_preview[item_id] = labels
        if spec.many:
            previews[spec.param] = many_preview
        else:
            previews[spec.param] = many_preview[values[0]]
    return previews


def identity_drift_error(target: str, what: str, actual: Any, expected: str, tool_name: str) -> RuntimeError:
    """Same message as verify_identity's drift case, for tools that already
    hold the freshly fetched object and compare inline."""
    return RuntimeError(
        f"NOT executed on '{target}': {what} is now {actual!r} but the "
        f"approval card said {expected!r} — the ID names something else "
        f"here, or the object changed while the card sat waiting. Re-run "
        f"{tool_name} for a fresh card."
    )


async def multi_instance_write(
    *,
    tool_name: str,
    action_summary: str,
    parameters: dict[str, Any],
    target_names: list[str],
    apply_one: Callable[[str], Awaitable[dict[str, Any]]],
    risk_level: str = "high",
    response_extras: dict[str, Any] | None = None,
) -> str:
    """Run a WRITE action across ``target_names`` after one Teams approval.

    Replaces the ``@multi_instance`` + ``@with_approval`` stack, which sent
    one approval card per instance. The card describes the action and the
    full target list; on approval, ``apply_one(name)`` runs once per target
    under the shared concurrency semaphore. Per-instance exceptions land in
    the ``errors`` map of the consolidated envelope. In auto mode
    (``SUMO_MCP_APPROVAL_MODE=auto``) the fan-out runs inline and the
    envelope comes back in ``data.action_result`` (see ``submit_for_approval``).

    Args:
        tool_name: Tool name (used on the approval card and in logs).
        action_summary: Short rendering of the action for the card — e.g.
            ``f"delete_rule({rule_id})"``. The helper appends the target list.
        parameters: Parameters dict shown on the approval card.
        target_names: Resolved instance names (use ``_resolve_targets``).
        apply_one: Async callable invoked once per target instance. Should
            raise on per-instance failure; the helper catches and reports it.
        risk_level: Risk level for the approval card.
        response_extras: Extra fields merged into the immediate response data.
    """
    targets_preview = ", ".join(target_names[:5]) + ("..." if len(target_names) > 5 else "")
    description = f"{action_summary} across {len(target_names)} instance(s): {targets_preview}"

    async def _execute() -> dict[str, Any]:
        return await multi_apply(target_names, apply_one, tool_name=tool_name)

    extras = {"target_instances": target_names}
    if response_extras:
        extras.update(response_extras)

    return await submit_for_approval(
        tool_name=tool_name,
        description=description,
        parameters=parameters,
        execute=_execute,
        risk_level=risk_level,
        response_extras=extras,
        response_message=(
            f"Single approval request sent to Teams for {tool_name} "
            f"across {len(target_names)} instance(s). "
            f"Run the watch_command with run_in_background to be "
            f"notified when the approval completes."
        ),
        target_names=target_names,
    )
