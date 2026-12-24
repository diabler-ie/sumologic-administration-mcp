"""CSE Rule Tuning Expression tools."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_cse
from ..cache import store_paginated
from ..util import (
    error_warrants_verification,
    format_response,
    parse_id_list,
    safe_id,
    tool_safe,
    write_tool,
)
from ..util import identity_guard, label_cse_name
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, verify_identity, label_fetcher,
)
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)

# Settle time before a post-error read-back, in case the write lands
# asynchronously behind the error response (mirrors tools/users.py).
_VERIFY_DELAY_SECONDS = 2.0

# Default delay (seconds) before the post-create drift re-verification fires.
# Sumo's tuning-expression API can silently drop ruleIds bindings sometime after
# the POST returns success (resources/api_gotchas.md § Rule Tuning Expressions,
# "ruleIds binding drift").  An immediate post-POST GET sees the binding present;
# a GET 30+ seconds later may show ruleIds=[].  A short delay catches the
# common drift window without making fan-out unbearably slow.
DEFAULT_DRIFT_VERIFY_DELAY_SECONDS = 30

# Max gap IDs probed during ghost resolution — mirrors the default
# gap_probe_limit on audit_tuning_expressions.
GHOST_GAP_PROBE_LIMIT = 50

# Sumo caps the tuning-expression name at 100 characters but surfaces an
# over-long name as an opaque HTTP 500 "An unknown error occurred" on POST
# (nothing persisted), not a 400 — so the error text never says why.
# Observed 2026-09-03 (121-char name, 37/37 instances) and 2026-10-15
# (102 chars failed twice, 100 chars succeeded). Checked client-side so the
# caller gets a legible error before the confirm-token round trip.
TE_NAME_MAX_LEN = 100


def _te_name_error(name: str) -> str | None:
    """Return an error message if `name` exceeds Sumo's TE name cap, else None."""
    if len(name) <= TE_NAME_MAX_LEN:
        return None
    return (
        f"Tuning expression name is {len(name)} characters; Sumo caps it at "
        f"{TE_NAME_MAX_LEN}. The API rejects longer names with an opaque HTTP "
        f"500 (nothing is written), so this is refused before the POST. "
        f"Shorten the name by at least {len(name) - TE_NAME_MAX_LEN} "
        f"character(s). See sumo://reference/api-gotchas § Rule Tuning "
        f"Expressions."
    )


async def _resolve_ghost_tuning_expression(
    instance: str,
    name: str,
    fields: dict[str, Any],
) -> dict[str, Any] | None:
    """Detect and resolve ghost tuning expression name reservations.

    When a create partially fails, Sumo Logic can allocate the expression name
    (reserving a sequential ID) without persisting a visible object.  Subsequent
    creates fail with 400 "already exists" but the expression doesn't appear in
    list results.  This function finds the ghost by probing gap IDs, deletes it,
    and retries the create.

    Returns the created expression dict on success, or None if resolution failed.
    Raises RuntimeError if the TE listing was truncated — a real same-named TE
    could exist beyond the cap, and deleting a "gap" ID would then destroy it.
    """
    try:
        result = await paginate_cse(
            instance, "/sec/v1/rule-tuning-expressions", max_items=500,
        )
    except Exception:
        return None

    if result.truncated:
        raise RuntimeError(
            f"Tuning-expression listing on {instance} was truncated at "
            f"{len(result.items)} items — refusing ghost resolution for "
            f"{name!r}: a real tuning expression with this name may exist "
            f"outside the returned rows and gap-probing could delete a live TE. "
            f"Resolve the name conflict manually."
        )

    existing_names = {item.get("name") for item in result.items}
    if name in existing_names:
        return None  # genuine duplicate, not a ghost

    # Find gap IDs in the sequence
    existing_ids: set[int] = set()
    for item in result.items:
        id_str = item.get("id", "")
        if id_str.startswith("TUNING-EXPRESSION-"):
            try:
                existing_ids.add(int(id_str.rsplit("-", 1)[-1]))
            except ValueError:
                pass

    if not existing_ids:
        return None

    gap_ids = [i for i in range(1, max(existing_ids) + 2) if i not in existing_ids]
    if len(gap_ids) > GHOST_GAP_PROBE_LIMIT:
        logger.warning(
            "ghost resolution on %s: %d gap IDs found, probing only the first %d",
            instance, len(gap_ids), GHOST_GAP_PROBE_LIMIT,
        )
        gap_ids = gap_ids[:GHOST_GAP_PROBE_LIMIT]

    for gap_id in gap_ids:
        try:
            probe = await request(
                instance, "GET", f"/sec/v1/rule-tuning-expressions/{gap_id}",
            )
            if probe.status_code == 404:
                # Expected for a true gap — the ID was never (or no longer) used.
                continue
            if probe.status_code >= 400:
                logger.warning(
                    "ghost probe of TUNING-EXPRESSION-%s on %s failed: HTTP %s: %s",
                    gap_id, instance, probe.status_code, probe.text[:200],
                )
                continue
            data = probe.json()
            ghost = data.get("data", data)
            if ghost.get("name") == name:
                resp = await request(
                    instance, "DELETE", f"/sec/v1/rule-tuning-expressions/{gap_id}",
                )
                ensure_success(resp)
                logger.info(
                    "Deleted ghost tuning expression ID %s (name=%r) on %s",
                    gap_id, name, instance,
                )
                retry_resp = await request(
                    instance, "POST", "/sec/v1/rule-tuning-expressions",
                    json={"fields": fields},
                )
                ensure_success(retry_resp)
                return retry_resp.json().get("data", {})
        except Exception as e:
            logger.warning(
                "ghost probe/resolve of TUNING-EXPRESSION-%s on %s failed: %s",
                gap_id, instance, e,
            )
            continue

    return None


async def _verify_rule_bindings(
    instance: str,
    expression_id: str,
    expected_rule_ids: list[str],
    expected_global: bool,
) -> tuple[str, dict[str, Any] | None]:
    """Re-fetch a tuning expression and verify ruleIds match what was requested.

    Returns a (warning, actual_data) tuple. `warning` is an empty string if
    everything matches, or a description of the discrepancy. `actual_data` is
    the fetched expression dict (or None if the GET itself failed).

    Callers should prefer the returned actual_data over the POST response body
    when building their response: Sumo's POST returns ruleIds=null even on a
    successful binding, so the GET is the only authoritative view of state.

    Never raises — verification failures are surfaced in the tool response,
    not as exceptions.
    """
    try:
        data = await request_json(
            instance, "GET", f"/sec/v1/rule-tuning-expressions/{expression_id}",
        )
        actual = data.get("data", data)
        actual_rule_ids = actual.get("ruleIds") or []
        actual_global = actual.get("isGlobal", False)

        problems: list[str] = []

        if expected_global and not actual_global:
            problems.append("isGlobal was requested as True but persisted as False")
        elif not expected_global and actual_global:
            problems.append("isGlobal was not requested but persisted as True")

        if not expected_global and expected_rule_ids:
            expected_set = set(expected_rule_ids)
            actual_set = set(actual_rule_ids)
            missing = sorted(expected_set - actual_set)
            extra = sorted(actual_set - expected_set)
            if missing:
                problems.append(f"ruleIds NOT persisted (orphaned): {missing}")
            if extra:
                problems.append(f"unexpected ruleIds present: {extra}")
            if not actual_rule_ids:
                problems.append(
                    "CRITICAL: ruleIds is empty — expression is orphaned and has no effect"
                )

        if problems:
            warning = "VERIFICATION FAILED: " + "; ".join(problems)
            logger.warning("verify_rule_bindings %s on %s: %s", expression_id, instance, warning)
            return warning, actual

        logger.debug("verify_rule_bindings %s on %s: OK (ruleIds=%s)", expression_id, instance, actual_rule_ids)
        return "", actual
    except Exception as e:
        msg = f"Post-write verification could not complete: {e}"
        logger.warning("verify_rule_bindings %s on %s: %s", expression_id, instance, msg)
        return msg, None


async def _delayed_verify_and_repair(
    instance: str,
    expression_id: str,
    expected_rule_ids: list[str],
    expected_global: bool,
    delay_seconds: int,
) -> tuple[str, dict[str, Any] | None]:
    """Re-verify a tuning expression after a delay; auto-repair drift if found.

    Sumo's tuning-expression POST can return success and an immediate GET can
    confirm the binding is present, only for the binding to silently disappear
    seconds-to-minutes later (api_gotchas § "ruleIds binding drift").
    This helper sleeps `delay_seconds`, GETs the expression again, and if the
    binding has drifted to empty, issues a PUT to restore it.

    Returns a (notice, actual_data) tuple. `notice` is empty if no drift was
    detected.  `actual_data` is the most recent expression dict (or None if a
    GET failed).

    No-op when `expected_global` is True (global TEs legitimately have empty
    ruleIds) or `expected_rule_ids` is empty.

    Never raises — failures are surfaced in the tool response.
    """
    if expected_global or not expected_rule_ids:
        return "", None
    if delay_seconds <= 0:
        return "", None

    await asyncio.sleep(delay_seconds)
    warning, actual = await _verify_rule_bindings(
        instance, expression_id, expected_rule_ids, expected_global,
    )
    if not warning:
        # Still bound after the delay — done.
        return "", actual

    if actual is None:
        # The verification GET itself failed — we have no authoritative state
        # to repair from, and PUTting the near-empty fallback payload would
        # wipe the expression. Report and skip auto-repair.
        return (
            f"DRIFT CHECK INCONCLUSIVE (post-{delay_seconds}s): {warning}; "
            f"skipping auto-repair — re-check the expression manually"
        ), None

    actual_rule_ids = actual.get("ruleIds") or []
    if actual_rule_ids:
        # Bindings shifted to a different non-empty set.  Don't auto-repair —
        # surface the discrepancy and let the caller decide.
        return f"DRIFT DETECTED (post-{delay_seconds}s): {warning}", actual

    # ruleIds is empty.  Auto-repair via PUT.
    logger.warning(
        "drift_repair: %s on %s lost ruleIds binding %s; issuing PUT to restore",
        expression_id, instance, expected_rule_ids,
    )
    repair_fields = dict(actual)
    # Strip server-generated fields the PUT shouldn't include.
    for k in ("id", "created", "createdBy", "lastUpdated", "lastUpdatedBy"):
        repair_fields.pop(k, None)
    repair_fields["ruleIds"] = expected_rule_ids
    repair_fields.setdefault("isGlobal", expected_global)
    try:
        repair_resp = await request(
            instance, "PUT", f"/sec/v1/rule-tuning-expressions/{expression_id}",
            json={"fields": repair_fields},
        )
        ensure_success(repair_resp)
    except Exception as e:
        return (
            f"DRIFT DETECTED (post-{delay_seconds}s) and auto-repair FAILED: "
            f"ruleIds went empty; PUT to restore returned {e}"
        ), actual

    # Verify the repair stuck.
    repair_warning, repaired = await _verify_rule_bindings(
        instance, expression_id, expected_rule_ids, expected_global,
    )
    if repair_warning:
        return (
            f"DRIFT DETECTED (post-{delay_seconds}s) and auto-repair INCOMPLETE: "
            f"PUT returned 200 but {repair_warning}"
        ), repaired
    return (
        f"DRIFT REPAIRED: ruleIds went empty {delay_seconds}s after create; "
        f"restored via PUT"
    ), repaired


# ── Spurious-write-error reconciliation ─────────────────────────────────
# The TE API shares the user-management API's habit of returning errors
# for writes that applied (the "TE create 5xx may have succeeded" flake —
# e.g. a 2026-05-14 500 on one org during a 38-instance fan-out). An error
# that doesn't prove rejection triggers a read-back of actual state, so
# the caller gets ground truth instead of a false failure that invites a
# duplicate-creating retry. Explicit 4xx validation errors are real
# rejections and are never laundered into successes.


async def _find_te_by_name(instance: str, name: str) -> tuple[dict[str, Any] | None, str | None]:
    """Read-back after a failed-looking create: find a TE by name.

    Returns ``(te, problem)``: the matching expression dict if found, else
    None — with ``problem`` set when absence could not be proven (listing
    failed, or was truncated without a match).
    """
    try:
        result = await paginate_cse(
            instance, "/sec/v1/rule-tuning-expressions", max_items=1000,
        )
    except Exception as e:
        return None, f"read-back listing failed: {e}"
    for item in result.items:
        if item.get("name") == name:
            return item, None
    if result.truncated:
        return None, (
            f"read-back listing truncated at {len(result.items)} items "
            f"without finding the name"
        )
    return None, None


async def _reconcile_te_create(
    instance: str, name: str, expression: str, error: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Decide whether an errored TE create actually applied.

    Returns ``(created, error_out)``. ``created`` is the persisted
    expression dict when one with the same name AND expression exists —
    treat the write as a success. Otherwise ``error_out`` carries the
    original error, annotated when the read-back was inconclusive or found
    a same-named TE with different content (a collision, not this write).
    """
    await asyncio.sleep(_VERIFY_DELAY_SECONDS)
    found, problem = await _find_te_by_name(instance, name)
    if found is not None:
        if (found.get("expression") or "") == expression:
            logger.warning(
                "create TE %r on %s returned an error but the write "
                "verifiably applied as %s: %s",
                name, instance, found.get("id", ""), error,
            )
            return found, None
        return None, (
            f"{error} (post-error read-back found {found.get('id')!r} with "
            f"this name but a DIFFERENT expression — not this write; resolve "
            f"the name collision before retrying)"
        )
    if problem:
        return None, (
            f"{error} (post-error verification was inconclusive: {problem} — "
            f"check whether the expression exists before retrying)"
        )
    return None, error


async def _reconcile_te_update(
    instance: str, expression_id: str, intended_fields: dict[str, Any], error: str,
) -> tuple[dict[str, Any] | None, str | None]:
    """Decide whether an errored TE update actually applied.

    Returns ``(actual, error_out)``. ``actual`` is the expression's current
    state when every intended field matches it — treat the write as a
    success. ``ruleIds`` is deliberately excluded from the comparison: the
    binding-drift platform bug can legitimately empty it right after an
    applied PUT, and the binding verify/repair pass that runs next owns
    that field (and restores drift).
    """
    await asyncio.sleep(_VERIFY_DELAY_SECONDS)
    try:
        data = await request_json(
            instance, "GET", f"/sec/v1/rule-tuning-expressions/{expression_id}",
        )
    except Exception as e:
        return None, (
            f"{error} (post-error verification was inconclusive: read-back "
            f"GET failed: {e} — check the expression's actual state before "
            f"retrying)"
        )
    actual = data.get("data", data)
    for key, want in intended_fields.items():
        if key == "ruleIds":
            continue
        if actual.get(key) != want:
            return None, error
    logger.warning(
        "update TE %s on %s returned an error but the persisted state "
        "verifiably matches the request: %s",
        expression_id, instance, error,
    )
    return actual, None


async def _verify_te_absent(instance: str, expression_id: str) -> bool | None:
    """Read-back after a failed-looking delete.

    Returns True if the expression is confirmed gone (404), False if
    confirmed still present (200), None if the check itself failed
    (inconclusive).
    """
    try:
        resp = await request(
            instance, "GET", f"/sec/v1/rule-tuning-expressions/{expression_id}",
        )
    except Exception as e:
        logger.warning("Post-error verification GET failed on %s: %s", instance, e)
        return None
    if resp.status_code == 404:
        return True
    if resp.status_code == 200:
        return False
    return None


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_rule_tuning_expressions(
        instance: str,
        max_results: int = 200,
    ) -> str:
        """[READ] List all rule tuning expressions.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max expressions to return. Default 200.
        """
        result = await paginate_cse(
            instance, "/sec/v1/rule-tuning-expressions", max_items=max_results,
        )
        return store_paginated(result, f"tuning_expressions:{instance}")

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_rule_tuning_expression(
        instance: str,
        expression_id: str,
    ) -> str:
        """[READ] Get a rule tuning expression by ID.

        Args:
            instance: Name of the registered Sumo Logic instance.
            expression_id: The tuning expression's ID.
        """
        safe_id(expression_id, "expression_id")
        data = await request_json(
            instance, "GET", f"/sec/v1/rule-tuning-expressions/{expression_id}",
        )
        return format_response(data=data.get("data", data))

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("rule_ids", "/sec/v1/rules/{rule_ids}", label_cse_name, many=True)
    @write_tool
    async def create_rule_tuning_expression(
        instance: str,
        name: str,
        expression: str,
        is_global: bool = False,
        rule_ids: str = "",
        description: str = "",
        exclude: bool = True,
        enabled: bool = True,
        drift_verify_delay_seconds: int = DEFAULT_DRIFT_VERIFY_DELAY_SECONDS,
    ) -> str:
        """[WRITE] Create a rule tuning expression. Requires confirmation.

        Tuning expressions modify which records trigger a rule without changing
        the rule itself. Use exclude=True to prevent matching records from
        generating signals.

        Defends against the API's ruleIds binding drift (the binding can
        vanish seconds-to-minutes after a successful POST): re-verifies
        after `drift_verify_delay_seconds` and repairs an emptied binding,
        so the call takes that much longer. A create that errors without
        proving rejection (5xx, network drop) is read back; a confirmed
        write is reported as success annotated 'verified_after_error' — do
        NOT retry those. Details: sumo://reference/api-gotchas § Rule
        Tuning Expressions.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the tuning expression.
            expression: The boolean expression (e.g. 'metadata_product = "Meraki" AND http_url_tld IN ("o", "te")').
            is_global: If True, applies to all rules. If False, use rule_ids. Default False.
            rule_ids: Rule IDs to apply to — comma-separated ("LEGACY-S00042,MATCH-S00402")
                      or a JSON array of strings. Required if is_global is False.
                      IMPORTANT: Rule IDs are auto-assigned per instance and NOT
                      portable across instances. The same rule may have different
                      IDs on different instances. Verify by name before fan-out.
            description: Description of the tuning expression. Optional.
            exclude: If True, matching records are excluded. Default True.
            enabled: Whether the expression is active. Default True.
            drift_verify_delay_seconds: Seconds to wait after the immediate
                post-create verify before re-checking for ruleIds drift.
                Default 30.  Set to 0 to skip the delayed check.
        """
        logger.info("create_rule_tuning_expression: instance=%s, name=%r, global=%s", instance, name, is_global)
        if (name_err := _te_name_error(name)) is not None:
            return format_response(status="error", message=name_err)
        fields: dict[str, Any] = {
            "name": name,
            "expression": expression,
            "isGlobal": is_global,
            "exclude": exclude,
            "enabled": enabled,
        }
        if description:
            fields["description"] = description
        requested_rule_ids: list[str] = []
        if not is_global:
            requested_rule_ids = parse_id_list(rule_ids)
            if not requested_rule_ids:
                return format_response(
                    status="error",
                    message=(
                        "rule_ids is required when is_global=False — a tuning "
                        "expression with no rule bindings is inert and suppresses "
                        "nothing. Pass comma-separated rule IDs, or set "
                        "is_global=True to apply to all rules."
                    ),
                )
            fields["ruleIds"] = requested_rule_ids

        recovered_from = ""
        created: dict[str, Any] = {}
        resp = None
        try:
            resp = await request(
                instance, "POST", "/sec/v1/rule-tuning-expressions",
                json={"fields": fields},
            )
        except Exception as e:
            # Network-layer failure — the POST may have reached Sumo.
            err = str(e) or repr(e)
            if not error_warrants_verification(err):
                raise
            created_maybe, err_out = await _reconcile_te_create(
                instance, name, expression, err,
            )
            if created_maybe is None:
                raise RuntimeError(err_out) from e
            created, recovered_from = created_maybe, err

        if resp is not None:
            # Ghost resolution only applies to name-conflict 400s — other 400s
            # (invalid expression, bad ruleIds, ...) should surface as-is.
            body_lower = resp.text.lower() if resp.status_code == 400 else ""
            if resp.status_code == 400 and (
                "already exists" in body_lower or "duplicate" in body_lower
            ):
                logger.warning(
                    "create_rule_tuning_expression got 400 name-conflict for %r on %s — checking for ghost entry",
                    name, instance,
                )
                ghost_created = await _resolve_ghost_tuning_expression(instance, name, fields)
                if ghost_created:
                    expr_id = ghost_created.get("id", "")
                    logger.info("Tuning expression %r created as %s (resolved ghost)", name, expr_id)
                    verification, actual = await _verify_rule_bindings(
                        instance, expr_id, requested_rule_ids, is_global,
                    )
                    drift_notice, drift_actual = await _delayed_verify_and_repair(
                        instance, expr_id, requested_rule_ids, is_global,
                        drift_verify_delay_seconds,
                    )
                    msg = f"Tuning expression '{name}' created (resolved ghost entry)."
                    if verification:
                        msg += f" {verification}"
                    if drift_notice:
                        msg += f" {drift_notice}"
                    final = drift_actual or actual or ghost_created
                    return format_response(data={"data": final}, message=msg)

            try:
                ensure_success(resp)
            except Exception as e:
                # The documented flake: the POST 5xx may have applied anyway.
                err = str(e) or repr(e)
                if not error_warrants_verification(err):
                    raise
                created_maybe, err_out = await _reconcile_te_create(
                    instance, name, expression, err,
                )
                if created_maybe is None:
                    raise RuntimeError(err_out) from e
                created, recovered_from = created_maybe, err
            else:
                created = resp.json().get("data", {})

        expr_id = created.get("id", "")
        logger.info("Tuning expression %r created as %s", name, expr_id)

        verification, actual = await _verify_rule_bindings(
            instance, expr_id, requested_rule_ids, is_global,
        )
        drift_notice, drift_actual = await _delayed_verify_and_repair(
            instance, expr_id, requested_rule_ids, is_global,
            drift_verify_delay_seconds,
        )
        msg = f"Tuning expression '{name}' created."
        if recovered_from:
            msg = (
                f"Tuning expression '{name}' created — the POST returned an "
                f"error but the expression verifiably exists as {expr_id} "
                f"(verified_after_error: {recovered_from})."
            )
        if verification:
            msg += f" {verification}"
        if drift_notice:
            msg += f" {drift_notice}"
        # Prefer the most recent GET-verified state — Sumo's POST returns
        # ruleIds=null even when the binding persisted correctly, and the
        # state may have changed during the drift-verify delay.
        final = drift_actual or actual or created
        return format_response(data={"data": final}, message=msg)

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_rule_tuning_expression(
        instance: str,
        expression_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a rule tuning expression. Requires Teams approval.

        IMPORTANT: Tuning expression IDs are auto-assigned per instance and
        NOT portable across instances — the same ID can point to a different
        expression elsewhere. The expression's name is resolved on every
        target before the approval card is sent (so the approver sees what
        the ID names), a fan-out is refused when the ID names different
        expressions across targets, and the name is re-verified immediately
        before each delete; an expression that vanished while the card
        waited reports a no-op.

        A DELETE that 404s or errors without proving rejection (5xx,
        network drop) triggers a read-back: if the expression is verifiably
        gone, that instance reports success annotated with
        'verified_after_error' instead of a spurious failure.

        Args:
            instance: Name of the registered Sumo Logic instance.
            expression_id: The tuning expression's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(expression_id, "expression_id")
        target_names = _resolve_targets(instance, instances)
        fetch_name = label_fetcher(
            f"/sec/v1/rule-tuning-expressions/{expression_id}", label_cse_name,
        )
        what = f"tuning expression {expression_id}"

        # Identity capture on EVERY target before the card, single-instance
        # included (see delete_rule): the approver sees what the ID names,
        # a fan-out is refused when the ID names different expressions
        # across targets, and the apply-time re-check guards the wait.
        approved_names, ident_error = await capture_identities(
            target_names, fetch_name, what=what, must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_name = approved_names[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_name, approved_names[name], what=what,
                tool_name="delete_rule_tuning_expression", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = None
            try:
                resp = await request(
                    name, "DELETE", f"/sec/v1/rule-tuning-expressions/{expression_id}",
                )
                ensure_success(resp)
            except Exception as e:
                err = str(e) or repr(e)
                # 404 means "already gone" — the intended state may already
                # hold. 5xx/network errors may accompany an applied delete.
                # Either way, only the read-back decides.
                already_absent = resp is not None and resp.status_code == 404
                if not (already_absent or error_warrants_verification(err)):
                    raise
                await asyncio.sleep(_VERIFY_DELAY_SECONDS)
                absent = await _verify_te_absent(name, expression_id)
                if absent is None:
                    raise RuntimeError(
                        f"{err} (post-error verification was inconclusive — "
                        f"check the expression's actual state before retrying)"
                    ) from e
                if absent is False:
                    raise
                logger.warning(
                    "delete TE %s on %s returned an error but the expression "
                    "is verifiably gone: %s",
                    expression_id, name, err,
                )
                return {
                    "status": "success",
                    "verified_after_error": (
                        "already absent (DELETE returned 404)"
                        if already_absent
                        else f"DELETE errored but the expression is verifiably gone: {err}"
                    ),
                }
            logger.info("Tuning expression %s deleted on %s", expression_id, name)
            return {"status": "success"}

        parameters: dict[str, Any] = {
            "expression_id": expression_id, "expression_name": expected_name,
            "instances": target_names,
        }
        return await multi_instance_write(
            tool_name="delete_rule_tuning_expression",
            action_summary=f"delete_rule_tuning_expression({expression_id} ['{expected_name}'])",
            parameters=parameters,
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"expression_id": expression_id},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("expression_id", "/sec/v1/rule-tuning-expressions/{expression_id}", label_cse_name)
    @identity_guard("rule_ids", "/sec/v1/rules/{rule_ids}", label_cse_name, many=True)
    @write_tool
    async def update_rule_tuning_expression(
        instance: str,
        expression_id: str,
        name: str = "",
        description: str = "",
        expression: str = "",
        is_global: bool | None = None,
        rule_ids: str = "",
        exclude: bool | None = None,
        enabled: bool | None = None,
        drift_verify_delay_seconds: int = DEFAULT_DRIFT_VERIFY_DELAY_SECONDS,
    ) -> str:
        """[WRITE] Update a rule tuning expression. Requires confirmation.

        Tuning expressions filter records before rule evaluation — they
        prevent signal generation. The signal-level `suppressed=true` flag
        is a separate mechanism (signal suppression window, insight cooldown,
        automatic noise reduction); do not conflate the two when verifying
        effectiveness. See `sumo://reference/cse-rules` for details.

        Fetches the current expression first, then merges your changes on top.
        You only need to supply the fields you want to change.

        Same ruleIds drift defense and spurious-error read-back as
        `create_rule_tuning_expression` (re-verify after
        `drift_verify_delay_seconds`; a verified-applied update reports
        success annotated 'verified_after_error'). Details:
        sumo://reference/api-gotchas § Rule Tuning Expressions.

        Args:
            instance: Name of the registered Sumo Logic instance.
            expression_id: The tuning expression's ID.
            name: New name. Optional — keeps current value if omitted.
            description: New description. Optional — keeps current value if omitted.
            expression: New boolean expression. Optional — keeps current value if omitted.
            is_global: If True, applies to all rules. Optional.
            rule_ids: Rule IDs — comma-separated ("LEGACY-S00013,LEGACY-S00042")
                      or a JSON array of strings. Replaces existing bindings. Optional.
                      IMPORTANT: Rule IDs are NOT portable across instances — verify by name before fan-out.
            exclude: If True, matching records are excluded. Optional.
            enabled: Whether the expression is active. Optional.
            drift_verify_delay_seconds: Seconds to wait after the immediate
                post-update verify before re-checking for ruleIds drift.
                Default 30. Set to 0 to skip the delayed check.
        """
        safe_id(expression_id, "expression_id")
        logger.info("update_rule_tuning_expression: instance=%s, id=%s", instance, expression_id)
        if name and (name_err := _te_name_error(name)) is not None:
            return format_response(status="error", message=name_err)
        current_data = await request_json(
            instance, "GET", f"/sec/v1/rule-tuning-expressions/{expression_id}",
        )
        current = current_data.get("data", current_data)

        fields: dict[str, Any] = {
            "name": current.get("name", ""),
            "description": current.get("description", ""),
            "expression": current.get("expression", ""),
            "isGlobal": current.get("isGlobal", False),
            # `or []` — the GET can return ruleIds=null, which must not be
            # forwarded as a literal null in the PUT payload.
            "ruleIds": current.get("ruleIds") or [],
            "exclude": current.get("exclude", True),
            "enabled": current.get("enabled", True),
        }
        if name:
            fields["name"] = name
        if description:
            fields["description"] = description
        if expression:
            fields["expression"] = expression
        if is_global is not None:
            fields["isGlobal"] = is_global
        requested_rule_ids: list[str] | None = None
        if rule_ids:
            requested_rule_ids = parse_id_list(rule_ids)
            if not requested_rule_ids:
                return format_response(
                    status="error",
                    message=(
                        "rule_ids contained no valid IDs after parsing. Pass "
                        "comma-separated rule IDs (e.g. "
                        "\"LEGACY-S00013,LEGACY-S00042\") or a JSON array of "
                        "strings, or omit the parameter to keep the current "
                        "bindings."
                    ),
                )
            fields["ruleIds"] = requested_rule_ids
        if exclude is not None:
            fields["exclude"] = exclude
        if enabled is not None:
            fields["enabled"] = enabled
        if is_global is True:
            # Global expressions bind to every rule; sending ruleIds alongside
            # isGlobal=True is contradictory — drop them from the PUT payload.
            fields["ruleIds"] = []

        expected_global = fields["isGlobal"]
        effective_rule_ids = fields["ruleIds"] if isinstance(fields["ruleIds"], list) else []

        recovered_from = ""
        reconciled: dict[str, Any] | None = None
        try:
            resp = await request(
                instance, "PUT", f"/sec/v1/rule-tuning-expressions/{expression_id}",
                json={"fields": fields},
            )
            ensure_success(resp)
        except Exception as e:
            # Post-write 5xx / network drops may accompany an applied PUT
            # (same family as the user-management flake) — read back before
            # reporting failure.
            err = str(e) or repr(e)
            if not error_warrants_verification(err):
                raise
            reconciled, err_out = await _reconcile_te_update(
                instance, expression_id, fields, err,
            )
            if reconciled is None:
                raise RuntimeError(err_out) from e
            recovered_from = err
        logger.info("Tuning expression %s updated", expression_id)

        verification, actual = await _verify_rule_bindings(
            instance, expression_id, effective_rule_ids, expected_global,
        )
        drift_notice, drift_actual = await _delayed_verify_and_repair(
            instance, expression_id, effective_rule_ids, expected_global,
            drift_verify_delay_seconds,
        )
        msg = f"Tuning expression {expression_id} updated."
        if recovered_from:
            msg = (
                f"Tuning expression {expression_id} updated — the PUT "
                f"returned an error but the persisted state verifiably "
                f"matches the request (verified_after_error: {recovered_from})."
            )
        if verification:
            msg += f" {verification}"
        if drift_notice:
            msg += f" {drift_notice}"
        # Prefer the most recent GET-verified state — Sumo's PUT returns
        # ruleIds=null even when the binding persisted correctly, and the
        # state may have changed during the drift-verify delay.
        final = drift_actual or actual or reconciled
        response_data = {"data": final} if final else {"data": fields}
        return format_response(data=response_data, message=msg)

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def audit_tuning_expressions(
        instance: str,
        include_gap_probe: bool = False,
        gap_probe_limit: int = 50,
    ) -> str:
        """[READ] Audit tuning expressions for ghost-entry conditions.

        Two ghost types are checked:

        1. **Empty-ruleIds ghosts** — tuning expressions with `isGlobal=False`
           and `ruleIds=[]`.  Sumo's tuning-expression API can silently drop
           ruleIds bindings sometime after a successful POST or PUT
           (api-gotchas § "ruleIds binding drift"). These TEs are inert:
           they suppress nothing.  Always reported.

        2. **Missing-from-list ghosts** (when `include_gap_probe=True`) — TUNING-EXPRESSION-N
           IDs that are consumed (a gap in the sequence) but absent from the
           list response.  These are partially-created TEs that block same-name
           recreates with 400 "already exists" but are otherwise invisible.
           Probing requires one extra GET per gap ID, so this is opt-in.

        Use the output to drive remediation: `update_rule_tuning_expression`
        with the intended `rule_ids` for type-1 ghosts;
        `delete_rule_tuning_expression` against the gap ID for type-2 ghosts.

        Args:
            instance: Name of the registered Sumo Logic instance.
            include_gap_probe: If True, scan for missing-from-list ghosts by
                probing gap IDs in the TUNING-EXPRESSION-N sequence. Default False.
            gap_probe_limit: Max number of gap IDs to probe when
                `include_gap_probe=True`. Default 50.
        """
        result = await paginate_cse(
            instance, "/sec/v1/rule-tuning-expressions", max_items=1000,
        )

        empty_ruleids: list[dict[str, Any]] = []
        present_ids: set[int] = set()
        for item in result.items:
            id_str = item.get("id", "")
            if id_str.startswith("TUNING-EXPRESSION-"):
                try:
                    present_ids.add(int(id_str.rsplit("-", 1)[-1]))
                except ValueError:
                    pass
            if not item.get("isGlobal", False) and not (item.get("ruleIds") or []):
                empty_ruleids.append({
                    "id": id_str,
                    "name": item.get("name", ""),
                    "expression": item.get("expression", ""),
                    "enabled": item.get("enabled", False),
                    "exclude": item.get("exclude", True),
                    "created": item.get("created", ""),
                    "createdBy": item.get("createdBy", ""),
                    "lastUpdated": item.get("lastUpdated", ""),
                    "lastUpdatedBy": item.get("lastUpdatedBy", ""),
                    "description": (item.get("description") or "")[:300],
                })

        gap_ghosts: list[dict[str, Any]] = []
        gap_probe_errors: dict[str, str] = {}
        gap_probe_attempted = 0
        if include_gap_probe and present_ids and not result.truncated:
            gap_ids = sorted(
                i for i in range(1, max(present_ids) + 1) if i not in present_ids
            )[:gap_probe_limit]
            for gap_id in gap_ids:
                gap_probe_attempted += 1
                try:
                    resp = await request(
                        instance, "GET",
                        f"/sec/v1/rule-tuning-expressions/{gap_id}",
                    )
                    if resp.status_code == 404:
                        # The expected case for a true gap (deleted TE).
                        continue
                    data = ensure_success(resp).json()
                except Exception as e:
                    # Anything other than the 404 leaves the gap unresolved —
                    # report it rather than silently undercounting ghosts.
                    gap_probe_errors[f"TUNING-EXPRESSION-{gap_id}"] = str(e) or repr(e)
                    continue
                ghost = data.get("data", data)
                if ghost.get("name"):
                    gap_ghosts.append({
                        "id": f"TUNING-EXPRESSION-{gap_id}",
                        "name": ghost.get("name", ""),
                        "expression": ghost.get("expression", ""),
                        "ruleIds": ghost.get("ruleIds") or [],
                        "isGlobal": ghost.get("isGlobal", False),
                        "enabled": ghost.get("enabled", False),
                        "created": ghost.get("created", ""),
                        "createdBy": ghost.get("createdBy", ""),
                    })

        data_out: dict[str, Any] = {
            "total_expressions": len(result.items),
            "empty_ruleids_count": len(empty_ruleids),
            "empty_ruleids": empty_ruleids,
            "gap_probe_attempted": gap_probe_attempted,
            "missing_from_list_count": len(gap_ghosts),
            "missing_from_list": gap_ghosts,
        }
        if result.truncated:
            data_out["truncated"] = True
            data_out["warning"] = result.warning or "The tuning-expression listing reached its limit."
            if include_gap_probe:
                data_out["warning"] += " Gap probes skipped because the listing is incomplete."
        if gap_probe_errors:
            data_out["gap_probe_errors"] = gap_probe_errors
            data_out["warning"] = (
                f"{len(gap_probe_errors)} gap probe(s) failed with non-404 "
                f"errors — those IDs are unresolved, not confirmed gaps."
            )
        return format_response(data=data_out)
