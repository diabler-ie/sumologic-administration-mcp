"""Partition management tools."""

from __future__ import annotations

import logging
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, paginate_token, request, request_json
from ..util import format_response, parse_bool_arg, safe_id, tool_safe, write_tool
from ..multi import multi_instance, _resolve_targets, multi_instance_write
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)


def _default_search_flag_warning(
    name: str, tier: str, requested: bool, persisted: Any,
) -> str | None:
    """Warn when isIncludedInDefaultSearch did not persist as requested.

    On non-Flex orgs the flag is fixed by tier: Continuous is always in
    default search, Frequent/Infrequent never are. POST /v1/partitions
    returns 200 and silently stores the tier's value instead of the
    requested one (api_gotchas.md "isIncludedInDefaultSearch is fixed by
    tier on non-Flex accounts"). Compared on read-back so the caller is told.
    """
    if persisted is None or bool(persisted) == requested:
        return None
    return (
        f"isIncludedInDefaultSearch was requested as {requested} but "
        f"partition {name!r} persisted {bool(persisted)}. On non-Flex "
        f"accounts the flag is fixed by analytics tier ({tier}: Continuous "
        f"partitions are always in default search, Frequent/Infrequent never "
        f"are) and the API accepts the request without applying it. Searches "
        f"must scope with _index={name} explicitly if the data is excluded."
    )


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_partitions(instance: str, max_results: int = 1000) -> str:
        """[READ] List all index partitions with their routing expressions and retention.

        Auto-paginates to return the complete set.

        A partition's `name` field is the value used after `_index=` in search
        queries — e.g., partition `sec_record_audit` is queried as
        `_index=sec_record_audit`. CSE partitions have `indexType=NormalizedSecurityView`.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max partitions to return. Default 1000.
        """
        result = await paginate_token(
            instance, "/v1/partitions", items_key="data",
            max_items=max_results, page_size=100,
        )
        partitions = result.items
        return format_response(
            data={"partitions": partitions, "count": len(partitions), "truncated": result.truncated},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_partition(instance: str, partition_id: str) -> str:
        """[READ] Get details of a specific partition.

        The partition's `name` field is the value used after `_index=` in
        search queries.

        Args:
            instance: Name of the registered Sumo Logic instance.
            partition_id: The partition's ID.
        """
        safe_id(partition_id, "partition_id")
        data = await request_json(instance, "GET", f"/v1/partitions/{partition_id}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_partition(
        instance: str,
        name: str,
        routing_expression: str,
        analytics_tier: str = "continuous",
        retention_period: int = -1,
        is_compliant: bool = False,
        is_included_in_default_search: bool = True,
    ) -> str:
        """[WRITE] Create a new index partition. Requires confirmation before execution.

        The partition's `name` becomes the value used after `_index=` in search
        queries (e.g., name `foo_logs` → `_index=foo_logs`).

        ⚠ CLOUD SIEM: only Continuous-tier data is forwarded to Cloud SIEM.
        Routing CSE-bound data (anything an FER or source field marks
        `_siemforward=true`) into a "frequent" or "infrequent" partition
        silently severs its CSE record flow — no error, no failure records,
        detections just stop (verified in production 2026-08-29). Scope
        non-Continuous carves to data that is NOT CSE-forwarded; the safest
        pattern is routing on `_siemforward=false` itself. Note the routing
        expression is immutable after creation.

        ⚠ OVERLAP = DUPLICATION: a message matching more than one partition's
        routing expression is stored and billed in EVERY matching partition
        (verified 2026-10-08; no first-match-wins). Fine when deliberate (a
        few MB/day carved from an Infrequent partition into a Continuous one
        for cheap dashboards); ruinous when accidental — diff the expression
        against list_partitions first. Routing starts at creation (~30 s),
        nothing is backfilled.

        Non-Flex accounts: `is_included_in_default_search` is advisory —
        Continuous partitions are always in default search (the API persists
        true and update rejects false), Frequent/Infrequent always excluded.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Partition name (max 255 chars). This is what gets queried via `_index=`.
            routing_expression: Query defining what data routes to this partition.
            analytics_tier: Data tier — "continuous", "frequent", or "infrequent".
            retention_period: Days to retain data, or -1 for account default.
            is_compliant: Mark as compliant (retention can only increase after).
            is_included_in_default_search: Include in default search scope.
        """
        logger.info("create_partition: instance=%s, name=%s, tier=%s", instance, name, analytics_tier)
        body: dict[str, Any] = {
            "name": name,
            "routingExpression": routing_expression,
            "analyticsTier": analytics_tier,
            "retentionPeriod": retention_period,
            "isCompliant": is_compliant,
            "isIncludedInDefaultSearch": is_included_in_default_search,
        }
        resp = await request(instance, "POST", "/v1/partitions", json=body)
        ensure_success(resp)
        data = resp.json()
        pid = data.get("id", "unknown")
        logger.info("Partition %r created (id=%s) on %s", name, pid, instance)
        warnings: list[str] = []
        if analytics_tier.lower() != "continuous":
            warnings.append(
                "Non-Continuous tier: data routed to this partition will NOT be "
                "forwarded to Cloud SIEM — silently (no error, no failure records; "
                "verified 2026-08-29). Confirm the routing expression cannot capture "
                "_siemforward=true data before relying on CSE detections for it."
            )
        # Read back: the create response can echo the request while the
        # stored flag is the tier default (non-Flex orgs).
        persisted_flag: Any = None
        if pid != "unknown":
            try:
                readback = await request_json(instance, "GET", f"/v1/partitions/{pid}")
                persisted_flag = readback.get("isIncludedInDefaultSearch")
                data = readback
            except Exception as e:  # read-back is best-effort; the create succeeded
                logger.warning("Partition %s read-back failed: %s", pid, e)
                warnings.append(
                    f"Created, but the read-back GET failed ({e}); verify "
                    f"isIncludedInDefaultSearch with get_partition."
                )
        flag_warning = _default_search_flag_warning(
            name, analytics_tier, is_included_in_default_search, persisted_flag,
        )
        if flag_warning:
            warnings.append(flag_warning)
        extra: dict[str, Any] = {}
        if warnings:
            extra["warning"] = " | ".join(warnings)
        return format_response(
            data=data,
            message=f"Partition '{name}' created (id={pid}), tier={analytics_tier}.",
            **extra,
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def update_partition(
        instance: str,
        partition_id: str,
        retention_period: int = 0,
        is_compliant: str = "",
        is_included_in_default_search: str = "",
        reduce_retention_period_immediately: bool = False,
        instances: str = "",
    ) -> str:
        """[WRITE] Update an existing partition. Requires Teams approval.

        Only retention, compliance, and default-search inclusion can be changed.
        Name and routing expression are immutable after creation.
        Default-search inclusion is only changeable on Flex accounts; elsewhere
        the API rejects it (`IsIncludedInDefaultSearchMustBeNone`) because the
        tier fixes it (Continuous = included, Frequent/Infrequent = excluded). The partition's
        name is the value used after `_index=` in search queries.

        Args:
            instance: Name of the registered Sumo Logic instance.
            partition_id: The partition's ID.
            retention_period: New retention in days. 0 to keep current, -1 for account default.
            is_compliant: "true" or "false". Leave empty to keep current.
            is_included_in_default_search: "true" or "false". Leave empty to keep current.
            reduce_retention_period_immediately: Required by the API when lowering
                retention_period. False (default) means the reduction takes effect
                after 7 days; true deletes data older than the new retention
                immediately. Ignored when retention is unchanged or increased.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(partition_id, "partition_id")
        body: dict[str, Any] = {}
        if retention_period != 0:
            body["retentionPeriod"] = retention_period
            body["reduceRetentionPeriodImmediately"] = reduce_retention_period_immediately
        try:
            compliant_arg = parse_bool_arg(is_compliant, "is_compliant")
            default_search_arg = parse_bool_arg(
                is_included_in_default_search, "is_included_in_default_search",
            )
        except ValueError as e:
            return format_response(status="error", message=str(e))
        if compliant_arg is not None:
            body["isCompliant"] = compliant_arg
        if default_search_arg is not None:
            body["isIncludedInDefaultSearch"] = default_search_arg

        if not body:
            return format_response(status="error", message="No changes specified.")

        target_names = _resolve_targets(instance, instances)

        # Capture each target partition's identity and the CURRENT values of
        # the fields being changed BEFORE the card is sent (TOCTOU,
        # 2026-08-28 review port from qualys-mcp): partition IDs are
        # per-instance, so the approver must see which partition the ID
        # names on every target, and execution must abort if the baseline
        # it was approved against has drifted.
        _BASELINE_FIELDS = {
            "retentionPeriod", "isCompliant", "isIncludedInDefaultSearch",
        }
        approved_state: dict[str, dict[str, Any]] = {}
        for target in target_names:
            resp = await request(target, "GET", f"/v1/partitions/{partition_id}")
            if resp.status_code == 404:
                return format_response(
                    status="error",
                    message=(
                        f"Partition {partition_id} not found on instance "
                        f"'{target}' — partition IDs are per-instance; verify "
                        f"with list_partitions. No approval card was sent."
                    ),
                )
            ensure_success(resp)
            current = resp.json()
            approved_state[target] = {
                "name": current.get("name"),
                **{k: current.get(k) for k in _BASELINE_FIELDS if k in body},
            }

        async def _apply_one(name: str) -> dict[str, Any]:
            # Revalidate before mutating: same partition, same baseline.
            resp = await request(name, "GET", f"/v1/partitions/{partition_id}")
            if resp.status_code == 404:
                raise RuntimeError(
                    f"NOT updated on '{name}': partition {partition_id} no "
                    f"longer exists — it vanished between approval and "
                    f"execution."
                )
            ensure_success(resp)
            current = resp.json()
            approved = approved_state.get(name, {})
            if current.get("name") != approved.get("name"):
                raise RuntimeError(
                    f"NOT updated on '{name}': partition {partition_id} is now "
                    f"named {current.get('name')!r} but the approval card said "
                    f"{approved.get('name')!r} — re-run update_partition for a "
                    f"fresh card."
                )
            drifted = sorted(
                k for k in approved
                if k != "name" and current.get(k) != approved.get(k)
            )
            if drifted:
                raise RuntimeError(
                    f"NOT updated on '{name}': the current value(s) of "
                    f"{drifted} changed after the approval card was issued "
                    f"(someone else modified the partition) — re-run "
                    f"update_partition against the current state."
                )
            put_resp = await request(name, "PUT", f"/v1/partitions/{partition_id}", json=body)
            ensure_success(put_resp)
            logger.info("Partition %s updated on %s", partition_id, name)
            return put_resp.json()

        # Irreversible: retention reductions take 7 days to apply but are
        # otherwise sticky; compliance/default-search changes are not auditable
        # at the partition level after the fact. Always card-gated in enforce mode.
        return await multi_instance_write(
            tool_name="update_partition",
            action_summary=f"update_partition({partition_id}, {body})",
            parameters={
                "partition_id": partition_id, **body,
                "current_state": approved_state, "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"partition_id": partition_id},
        )

    @mcp.tool()
    @tool_safe
    @write_tool
    async def decommission_partition(
        instance: str,
        partition_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Decommission (delete) a partition. Requires Teams approval.

        Irreversible — a decommissioned partition cannot be re-enabled. It
        stops accepting new data (which then routes to sumologic_default;
        for CSE-bound data this RESTORES Cloud SIEM forwarding, since only
        Continuous-tier data forwards). Data already in the partition
        remains searchable via `_index=<name>` until its retention expires
        (verified 2026-08-29 — an earlier version of this docstring wrongly
        claimed queries return zero immediately).

        Args:
            instance: Name of the registered Sumo Logic instance.
            partition_id: The partition's ID to decommission.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(partition_id, "partition_id")
        target_names = _resolve_targets(instance, instances)

        # Identity capture before the card (TOCTOU, 2026-08-28 review port
        # from qualys-mcp): the card must say which partition NAME each
        # per-instance ID resolves to — decommissioning is irreversible.
        approved_names: dict[str, Any] = {}
        for target in target_names:
            resp = await request(target, "GET", f"/v1/partitions/{partition_id}")
            if resp.status_code == 404:
                return format_response(
                    status="error",
                    message=(
                        f"Partition {partition_id} not found on instance "
                        f"'{target}' — partition IDs are per-instance; verify "
                        f"with list_partitions. No approval card was sent."
                    ),
                )
            ensure_success(resp)
            current = resp.json()
            if current.get("isActive") is False:
                return format_response(
                    status="error",
                    message=(
                        f"Partition {partition_id} "
                        f"('{current.get('name')}') on instance '{target}' is "
                        f"already inactive/decommissioned — nothing to do; no "
                        f"approval card was sent."
                    ),
                )
            approved_names[target] = current.get("name")

        async def _apply_one(name: str) -> dict[str, Any]:
            # Revalidate before the irreversible POST.
            resp = await request(name, "GET", f"/v1/partitions/{partition_id}")
            if resp.status_code == 404:
                return {
                    "status": "success",
                    "message": (
                        f"Partition {partition_id} no longer exists on "
                        f"'{name}' — nothing to decommission."
                    ),
                }
            ensure_success(resp)
            current = resp.json()
            if current.get("name") != approved_names.get(name):
                raise RuntimeError(
                    f"NOT decommissioned on '{name}': partition {partition_id} "
                    f"is now named {current.get('name')!r} but the approval "
                    f"card said {approved_names.get(name)!r} — re-run "
                    f"decommission_partition for a fresh card."
                )
            if current.get("isActive") is False:
                return {
                    "status": "success",
                    "message": (
                        f"Partition {partition_id} ('{current.get('name')}') "
                        f"on '{name}' is already inactive — nothing to do."
                    ),
                }
            dec_resp = await request(name, "POST", f"/v1/partitions/{partition_id}/decommission")
            ensure_success(dec_resp)
            logger.info("Partition %s decommissioned on %s", partition_id, name)
            return {"status": "success", "partition_name": current.get("name")}

        # Irreversible: a decommissioned partition cannot be re-enabled — data is
        # deleted per retention policy and the _index name stops resolving.
        return await multi_instance_write(
            tool_name="decommission_partition",
            action_summary=f"decommission_partition({partition_id})",
            parameters={
                "partition_id": partition_id,
                "partition_names": approved_names,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"partition_id": partition_id},
        )
