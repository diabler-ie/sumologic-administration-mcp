"""Safety-model enforcement: WRITE markers and guard tiers on every tool.

The ``@multi_instance`` decorator verifies @write_tool/[WRITE] agreement at
decoration time, but only for tools that use it — the ``multi_instance_write``
cohort (including every delete tool) was previously enforced by nothing.
These tests close that gap for the whole registered tool surface.
"""

from __future__ import annotations

import inspect


def _registered_tools():
    from sumologic_mcp.server import mcp
    return sorted(mcp._tool_manager._tools.items())


def test_write_marker_matches_write_tool_decorator() -> None:
    """[WRITE] in the docstring and @write_tool must agree for every tool.

    ``functools.wraps`` copies ``__dict__``, so ``_is_write`` set by
    @write_tool on the innermost function is visible on the outermost
    wrapper that FastMCP registers.
    """
    mismatches = []
    for name, tool in _registered_tools():
        fn = tool.fn
        doc = (tool.description or fn.__doc__ or "")
        has_marker = "[WRITE]" in doc
        is_write = getattr(fn, "_is_write", False)
        if has_marker != is_write:
            mismatches.append(
                f"  {name}: docstring [WRITE]={has_marker}, @write_tool={is_write}"
            )
    assert not mismatches, (
        "Tools where the [WRITE] docstring marker and @write_tool disagree "
        "(apply @write_tool as the innermost decorator and keep [WRITE] at "
        "the start of the docstring, or remove both):\n"
        + "\n".join(mismatches)
    )


def test_confirm_gate_sits_outside_fan_out() -> None:
    """@confirm_with_user must wrap OUTSIDE @multi_instance.

    Stacked inside, the fan-out calls the gate once per instance: phase one
    returns a multi-instance envelope reporting ``succeeded: N`` while nothing
    executed (each instance nests its own token), and phase two can only ever
    confirm one instance. The six CSE rule creators shipped that way from the
    2026-06-10 marker era until the 2026-09-03 review. The exposed signature
    reveals the order: the outer decorator appends its parameter last, so
    ``confirm_token`` must come after ``instances``.
    """
    inside_out = []
    for name, tool in _registered_tools():
        params = list(inspect.signature(tool.fn).parameters)
        if "instances" in params and "confirm_token" in params:
            if params.index("confirm_token") < params.index("instances"):
                inside_out.append(f"  {name}")
    assert not inside_out, (
        "Tools whose @confirm_with_user is stacked INSIDE @multi_instance "
        "(reorder to @tool_safe / @confirm_with_user / @multi_instance / "
        "@write_tool):\n" + "\n".join(inside_out)
    )


def test_every_write_tool_has_a_guard_tier() -> None:
    """Every @write_tool must be approval-gated or confirm-with-user marked.

    The three-tier model (approval.py): READ tools run autonomously; soft-tier
    WRITE tools carry @confirm_with_user; hard-tier WRITE tools route through
    multi_instance_write / submit_for_approval. A WRITE tool with neither tier
    is invokable autonomously by the agent — a silent hole in the safety model.
    """
    unguarded = []
    for name, tool in _registered_tools():
        fn = tool.fn
        if not getattr(fn, "_is_write", False):
            continue
        if getattr(fn, "_confirm_with_user", False):
            continue
        source = inspect.getsource(inspect.unwrap(fn))
        if "multi_instance_write(" in source or "submit_for_approval(" in source:
            continue
        unguarded.append(f"  {name}")
    assert not unguarded, (
        "WRITE tools with no guard tier (add @confirm_with_user or route "
        "through multi_instance_write/submit_for_approval):\n"
        + "\n".join(unguarded)
    )


# Hard-tier tools that are addressed by something other than a per-instance
# object ID, or that capture and re-verify identity by hand (they predate
# the shared helpers in multi.py). Every other tool routed through
# multi_instance_write / submit_for_approval must resolve what its ID names
# on every target before the card (capture_identities) so the approver sees
# a name, and re-check it at execution. Add here only with a reason.
_IDENTITY_CAPTURE_EXEMPT = {
    "create_user": "creates a new object — nothing pre-existing to resolve",
    "create_service_account": "creates a new object — nothing pre-existing to resolve",
    "create_service_account_access_key": (
        "single-instance mint keyed by service_account_id; candidate for "
        "capture (the card shows the id, not the account name)"
    ),
    "delete_user": "addressed by email; users.py resolves per target and re-checks before delete",
    "update_user": "addressed by email; users.py resolves per target and verifies applied state",
    "delete_service_account": "hand-rolled capture + pre-delete re-check (service_accounts.py)",
    "delete_collector": "hand-rolled capture + apply-time revalidation (collectors.py)",
    "delete_collectors_batch": "hand-rolled per-id capture + apply-time revalidation (collectors.py)",
    "decommission_partition": "hand-rolled capture + apply-time revalidation (partitions.py)",
    "update_partition": "hand-rolled capture + drift check on the approved fields (partitions.py)",
    "disable_scheduled_view": "hand-rolled capture + apply-time revalidation (scheduled_views.py)",
    "update_scheduled_view": "hand-rolled capture + drift check on the approved fields (scheduled_views.py)",
}


def _captures_identity(source: str) -> bool:
    return "capture_identities(" in source or "verify_identity(" in source


def _hard_tier_tools():
    for name, tool in _registered_tools():
        source = inspect.getsource(inspect.unwrap(tool.fn))
        if "multi_instance_write(" in source or "submit_for_approval(" in source:
            yield name, source


def test_every_hard_tier_tool_captures_identity_before_the_card() -> None:
    """A Teams card that cannot say what an ID names is not reviewable, and
    approval is human-paced, so the object must be re-checked at execution
    (TOCTOU). Each hard-tier tool either calls capture_identities or is
    listed in _IDENTITY_CAPTURE_EXEMPT with a reason. (A tool may capture through a
    module helper, in which case its own body shows the verify_identity
    call — a label cannot be verified without having been captured.)"""
    missing = [
        f"  {name}"
        for name, source in _hard_tier_tools()
        if name not in _IDENTITY_CAPTURE_EXEMPT and not _captures_identity(source)
    ]
    assert not missing, (
        "Hard-tier WRITE tools that send a card without resolving what the "
        "ID names on every target (use capture_identities + verify_identity, "
        "or add to _IDENTITY_CAPTURE_EXEMPT with a reason):\n" + "\n".join(missing)
    )


def test_identity_capture_exemptions_are_not_stale() -> None:
    hard = {name for name, _ in _hard_tier_tools()}
    stale = sorted(set(_IDENTITY_CAPTURE_EXEMPT) - hard)
    assert not stale, f"Exempt entries that are no longer hard-tier tools: {stale}"
    adopted = sorted(
        name for name, source in _hard_tier_tools()
        if name in _IDENTITY_CAPTURE_EXEMPT and _captures_identity(source)
    )
    assert not adopted, f"Tools that now capture identity — drop them from the exemptions: {adopted}"
