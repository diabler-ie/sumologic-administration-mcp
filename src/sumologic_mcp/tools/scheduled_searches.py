"""Scheduled Search management tools.

Uses the Sumo Logic Content Library Import API (/v2/content) to create
scheduled searches, since the direct /v1/scheduledSearches endpoint is not
available on all deployments. Content import is async — a job is started
and polled until complete.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..client import ensure_success, request, request_json, paginate_token
from ..content_jobs import wait_for_content_job
from ..util import format_response, safe_id, tool_safe, write_tool
from ..util import fanout_requires, identity_guard, label_content_path, label_name
from ..multi import (
    multi_instance, _resolve_targets, multi_instance_write,
    capture_identities, verify_identity, label_fetcher,
)
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)

async def _poll_import_job(
    instance_name: str, folder_id: str, job_id: str,
) -> dict[str, Any]:
    """Poll a content import job until it completes or times out."""
    return await wait_for_content_job(
        instance_name,
        f"/v2/content/folders/{folder_id}/import/{job_id}/status",
        what=f"Import job {job_id}", fetch=request_json,
    )


_ASYNC_FOLDER_PATHS = {"adminRecommended", "global"}


def _build_time_range_fields(
    time_range: str,
) -> tuple[str, str, dict[str, Any]]:
    """Parse a ``time_range`` string into the three SavedSearch fields it feeds.

    Returns ``(defaultTimeRange, displayableTimeRange, parseableTimeRange)``.

    Accepted forms:

    - Simple relative — ``"-20m"``, ``"-1h"``, ``"-1d"``. Window is
      ``[from, now]``; the schedule run anchors the upper bound at SchTime.
    - Bounded relative — ``"-20m..-5m"``. Window is ``[from, to]``, both
      anchored at SchTime. Useful when the underlying source has an
      ingestion lag (e.g. C2C connectors where ``_searchabletime`` trails
      ``_receipttime`` by 2-3 minutes): a ``"-20m..-5m"`` window absorbs
      that lag without overlap between consecutive 15-minute runs.
    - ``"-20m..now"`` is accepted as a synonym for ``"-20m"`` (the
      ``to=now`` upper bound is implicit when omitted).

    Sumo's content-import API rejects ``"-20m..-5m"`` in the
    ``displayableTimeRange`` field — only single-relative strings parse
    there. The helper splits the responsibility: ``parseableTimeRange``
    carries the real bounded range (both ``from`` and ``to`` set), while
    ``displayableTimeRange`` falls back to the ``from`` portion as a UI
    label.
    """
    raw = time_range.strip()
    if ".." in raw:
        from_part, to_part = raw.split("..", 1)
        from_rel = from_part.strip()
        to_rel = to_part.strip()
        if to_rel.lower() == "now":
            to_rel = ""
    else:
        from_rel = raw
        to_rel = ""

    parseable: dict[str, Any] = {
        "type": "BeginBoundedTimeRange",
        "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": from_rel},
        "to": (
            {"type": "RelativeTimeRangeBoundary", "relativeTime": to_rel}
            if to_rel
            else None
        ),
    }
    return from_rel, from_rel, parseable


async def _resolve_async_folder_id(
    instance: str, folder_path: str,
) -> str:
    """Resolve an async folder path (adminRecommended, global) to its real hex ID."""
    headers = {"isAdminMode": "true"} if folder_path == "adminRecommended" else {}
    resp = await request(
        instance, "GET", f"/v2/content/folders/{folder_path}",
        headers=headers,
    )
    ensure_success(resp)
    job_id = resp.json().get("id", "")
    if not job_id:
        raise ValueError(f"No job ID returned for {folder_path} on {instance}")

    status_data = await wait_for_content_job(
        instance, f"/v2/content/folders/{folder_path}/{job_id}/status",
        what=f"{folder_path} job", fetch=request_json,
    )
    st = status_data.get("status", "")
    if st == "Failed":
        raise ValueError(f"{folder_path} job failed on {instance}")
    if st == "Timeout":
        raise TimeoutError(f"{folder_path} job timed out on {instance}")

    folder_data = await request_json(
        instance, "GET",
        f"/v2/content/folders/{folder_path}/{job_id}/result",
    )
    real_id = folder_data.get("id", "")
    if not real_id:
        raise ValueError(f"No folder ID in {folder_path} result on {instance}")
    return real_id


# Valid create_scheduled_search notification types. Validated client-side:
# the old if/elif/else chain routed ANY unknown value to the email branch
# with an empty recipient list — a search that ran on schedule and notified
# nobody (2026-09-03 review).
_NOTIFICATION_TYPES = ("cse_signal", "webhook", "script_action", "email")


def _quartz_cron_error(expr: str) -> str | None:
    """Return an error if `expr` is not a plausible Quartz cron, else None.

    The content-import API wants Quartz cron (6-7 fields: sec min hour
    day-of-month month day-of-week [year]), not unix 5-field cron, and
    exactly one of day-of-month / day-of-week must be '?'. A bad expression
    is only rejected by the async import job ("Invalid cron schedule
    expression"), i.e. after the POST, via polling — so it is checked here
    first (api_gotchas.md "Cron expressions are Quartz format, not unix").
    """
    fields = expr.split()
    n = len(fields)
    if n == 5:
        return (
            f"cron_expression {expr!r} is unix 5-field cron; the Sumo content "
            f"API needs Quartz 6-7 field cron (sec min hour day-of-month month "
            f"day-of-week [year]). Prepend a seconds field and use '?' for "
            f"day-of-week, e.g. '0 {expr.split(' ', 4)[0]} {' '.join(fields[1:3])} ? *' "
            f"-> for '*/15 * * * *' use '0 */15 * * * ? *'."
        )
    if n not in (6, 7):
        return (
            f"cron_expression {expr!r} has {n} field(s); Quartz cron needs 6 or 7 "
            f"(sec min hour day-of-month month day-of-week [year])."
        )
    dom, dow = fields[3], fields[5]
    if dom != "?" and dow != "?":
        return (
            f"cron_expression {expr!r}: Quartz requires '?' in exactly one of "
            f"day-of-month (field 4, got {dom!r}) or day-of-week (field 6, got "
            f"{dow!r}). Use '?' for the one you are not constraining, e.g. "
            f"'0 0 8 * * ? *' (daily 08:00) or '0 0 8 ? * MON-FRI *' (weekdays)."
        )
    if dom == "?" and dow == "?":
        return (
            f"cron_expression {expr!r}: day-of-month and day-of-week cannot both "
            f"be '?'. One of them must carry a value or '*'."
        )
    return None


# Entity fields a CseSignalNotification query can populate (CSE schema v3
# names; the record is built from the query's output columns).
_CSE_SIGNAL_ENTITY_FIELDS = (
    "user_username", "user_email", "srcDevice_ip", "dstDevice_ip",
    "srcDevice_hostname", "dstDevice_hostname", "device_ip", "device_hostname",
    "srcDevice_mac", "dstDevice_mac", "device_mac", "targetUser_username",
    "file_hash_md5", "file_hash_sha1", "file_hash_sha256", "http_url",
)


def _cse_signal_query_warnings(query: str) -> list[str]:
    """Text-level check that a CseSignalNotification query names the fields CSE needs.

    The import accepts any query; a schedule whose output lacks
    `normalizedseverity`, `stage`, or an entity field runs on time and
    produces no signals, with no error anywhere (api_gotchas.md "CSE Signal
    notification requires specific query output fields"). This is a textual
    heuristic — fields can come from a lookup or view — so it warns rather
    than refuses.
    """
    q = query.lower()
    missing: list[str] = []
    if "normalizedseverity" not in q:
        missing.append("normalizedseverity (numeric 0-10)")
    if not re.search(r"\bstage\b", q):
        missing.append("stage (a MITRE ATT&CK tactic, e.g. 'Initial Access')")
    if not any(f.lower() in q for f in _CSE_SIGNAL_ENTITY_FIELDS):
        missing.append(
            "an entity field (user_username, srcDevice_ip, dstDevice_ip, "
            "srcDevice_hostname, ...)"
        )
    if not missing:
        return []
    return [
        "CseSignalNotification query check: the query text does not mention "
        + "; ".join(missing)
        + ". A CSE-signal schedule whose output lacks these fields is accepted, "
        "runs, and generates no signals with no error anywhere. Alias the "
        "output columns to the CSE schema names (e.g. `... as "
        "normalizedseverity`). Ignore this if the fields are produced by a "
        "lookup or view the text check cannot see."
    ]


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("folder_id", "/v2/content/{folder_id}/path", label_content_path, skip_values=("personal",))
    @identity_guard("webhook_id", "/v1/connections/{webhook_id}", label_name)
    @fanout_requires(forbid=("script_action_source_id",))
    @write_tool
    async def create_scheduled_search(
        instance: str,
        name: str,
        query: str,
        time_range: str,
        cron_expression: str,
        notification_type: str = "email",
        email_recipients: str = "",
        email_subject: str = "",
        webhook_id: str = "",
        webhook_payload: str = "",
        cse_record_type: str = "Authentication",
        script_action_source_id: str = "",
        folder_id: str = "personal",
        description: str = "",
        timezone: str = "UTC",
        threshold_count: int = 0,
        threshold_type: str = "group",
        threshold_operator: str = "gt",
    ) -> str:
        """[WRITE] Create a scheduled search via the Content Library Import API. Requires confirmation before execution.

        The search runs on a cron schedule. Supports multiple notification types
        including direct CSE Signal generation.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the scheduled search.
            query: The Sumo Logic search query.
            time_range: Relative time range: a single offset ("-2h",
                        "-15m", "-1d") for a [from, now] window, or the
                        bounded form "-FROM..-TO" ("-20m..-5m") to end
                        the window before now and absorb ingestion lag
                        (C2C feeds lag 2-3 min; see api-gotchas § Bounded
                        time windows). "-20m..now" equals "-20m".
            cron_expression: Quartz cron expression (6-7 fields: sec min hour
                             day-of-month month day-of-week [year]).
                             Examples: "0 */15 * * * ? *" (every 15 min),
                             "0 0 * * * ? *" (hourly),
                             "0 0 8 * * ? *" (daily at 8am).
            notification_type: Type of notification — "cse_signal", "webhook",
                               "script_action", or "email". Default "email".
            email_recipients: Comma-separated email addresses for email
                               notifications (e.g. "alerts@example.com,ops@example.com").
            email_subject: Custom email subject line for email notifications.
                               Supports {{SearchName}}, {{SearchDescription}},
                               {{TriggerCondition}} template variables. Default:
                               "Search Results: {{SearchName}}".
            webhook_id: ID of a webhook connection (required if notification_type
                        is "webhook"). Use list_connections to find IDs.
            webhook_payload: Custom JSON payload for webhook. Optional.
            cse_record_type: CSE record type when notification_type is "cse_signal".
                             Default "Authentication". Valid values: Audit,
                             AuditChange, AuditFile, AuditResourceAccess,
                             Authentication, Email, Endpoint, Network,
                             NetworkDHCP, NetworkDNS, NetworkHTTP, NetworkProxy,
                             Notification.
            script_action_source_id: Source ID (as a string) of an Installed
                                     Collector Script Action source; required
                                     for notification_type "script_action".
                                     Find it with list_sources. The collector
                                     must have enableActionSource=true in its
                                     user.properties on disk or it rejects
                                     script execution (api-gotchas § Script
                                     Action notifications).
            folder_id: Content Library folder ID to create in. Default "personal".
            description: Description. Optional.
            timezone: Schedule timezone. Default "UTC".
            threshold_count: Alert when result count exceeds this. Default 0.
            threshold_type: "group" or "message". Default "group".
            threshold_operator: "gt", "gte", "lt", "lte", "eq". Default "gt".
        """
        logger.info("create_scheduled_search: instance=%s, name=%r, notify=%s", instance, name, notification_type)
        if notification_type not in _NOTIFICATION_TYPES:
            return format_response(
                status="error",
                message=(
                    f"notification_type {notification_type!r} is not one of "
                    f"{list(_NOTIFICATION_TYPES)}. Rejected client-side: an unknown "
                    f"value used to fall through to an email notification with no "
                    f"recipients — a schedule that fires and tells nobody."
                ),
            )
        if notification_type == "email" and not [
            a for a in email_recipients.split(",") if a.strip()
        ]:
            return format_response(
                status="error",
                message="email_recipients is required when notification_type is 'email' — an empty toList notifies nobody.",
            )
        if notification_type == "webhook" and not webhook_id:
            return format_response(
                status="error",
                message="webhook_id is required when notification_type is 'webhook'. Use list_connections to find IDs.",
            )
        if (cron_err := _quartz_cron_error(cron_expression)) is not None:
            return format_response(status="error", message=cron_err)
        create_warnings: list[str] = []
        if notification_type == "cse_signal":
            create_warnings.extend(_cse_signal_query_warnings(query))
        if folder_id == "personal":
            folder_data = await request_json(instance, "GET", "/v2/content/folders/personal")
            folder_id = folder_data["id"]
        else:
            safe_id(folder_id, "folder_id")

        # Build the notification based on type
        notification: dict[str, Any]
        if notification_type == "cse_signal":
            notification = {
                "taskType": "CseSignalNotificationSyncDefinition",
                "recordType": cse_record_type,
            }
        elif notification_type == "webhook":
            notification = {
                "taskType": "WebhookSearchNotificationSyncDefinition",
                "webhookId": webhook_id,
                "payload": webhook_payload,
                "itemizeAlerts": True,
                "maxItemizedAlerts": 100,
            }
        elif notification_type == "script_action":
            if not script_action_source_id:
                return format_response(
                    status="error",
                    message="script_action_source_id is required when notification_type is 'script_action'.",
                )
            # The content-import API expects sourceId as a 16-char zero-padded
            # uppercase hex string, even though list_sources returns it as a
            # plain integer. Auto-convert if a decimal value was supplied.
            raw = str(script_action_source_id).strip()
            if raw.isdigit():
                source_id_hex = format(int(raw), "016X")
            else:
                source_id_hex = raw.upper().zfill(16)
            notification = {
                "taskType": "AlertSearchNotificationSyncDefinition",
                "sourceId": source_id_hex,
            }
        else:  # "email" — validated above
            to_list = [
                addr.strip() for addr in email_recipients.split(",")
                if addr.strip()
            ]
            subject = email_subject or "Search Results: {{SearchName}}"
            notification = {
                "taskType": "EmailSearchNotificationSyncDefinition",
                "toList": to_list,
                "subjectTemplate": subject,
                "includeQuery": True,
                "includeResultSet": True,
                "includeHistogram": False,
                "includeCsvAttachment": False,
            }

        default_tr, displayable_tr, parseable_tr = _build_time_range_fields(time_range)

        # Build content import payload
        import_def: dict[str, Any] = {
            "type": "SavedSearchWithScheduleSyncDefinition",
            "name": name,
            "description": description or name,
            "search": {
                "queryText": query,
                "defaultTimeRange": default_tr,
                "byReceiptTime": False,
                "viewName": "",
                "viewStartTime": None,
                "queryParameters": [],
            },
            "searchSchedule": {
                "cronExpression": cron_expression,
                "displayableTimeRange": displayable_tr,
                "parseableTimeRange": parseable_tr,
                "timeZone": timezone,
                "threshold": {
                    "thresholdType": threshold_type,
                    "operator": threshold_operator,
                    "count": threshold_count,
                },
                "notification": notification,
                "scheduleType": "Custom",
                "muteErrorEmails": False,
                "parameters": [],
            },
        }

        # Start the import job
        resp = await request(
            instance, "POST",
            f"/v2/content/folders/{folder_id}/import",
            json=import_def,
        )
        ensure_success(resp)
        job = resp.json()
        job_id = job.get("id", "")
        logger.info("Content import job started: %s", job_id)

        # Poll for completion
        result = await _poll_import_job(instance, folder_id, job_id)
        status = result.get("status", "Unknown")

        if status in ("Success", "PartialSuccess"):
            logger.info("Scheduled search %r created successfully", name)
            extra: dict[str, Any] = {}
            if create_warnings:
                extra["warning"] = " | ".join(create_warnings)
            return format_response(
                data=result,
                message=f"Scheduled search '{name}' created successfully (import status: {status}).",
                **extra,
            )
        else:
            logger.error("Import job %s failed: %s", job_id, result)
            return format_response(
                status="error",
                message=f"Import job {status}: {json.dumps(result)}",
            )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("content_id", "/v2/content/{content_id}/path", label_content_path)
    @write_tool
    async def update_scheduled_search(
        instance: str,
        content_id: str,
        query: str = "",
        name: str = "",
        description: str = "",
        time_range: str = "",
        cron_expression: str = "",
        timezone: str = "",
        email_recipients: str = "",
        email_subject: str = "",
        enabled: bool | None = None,
    ) -> str:
        """[WRITE] Update an existing scheduled search by ID. Requires confirmation before execution.

        Exports the current definition, applies changes, and re-imports it
        with overwrite into the search's original parent folder. If that
        folder cannot be resolved the update is REFUSED and nothing is
        written (importing elsewhere cannot overwrite the original, so the
        old schedule would keep firing next to a new copy). The content ID
        may change; if the search is
        renamed, the old copy is deleted after the new import succeeds.
        Only provided (non-empty) parameters are changed; everything else
        (notification config, threshold, schedule) is preserved.

        Args:
            instance: Name of the registered Sumo Logic instance.
            content_id: The content item's ID (e.g. "00000000064A078A").
            query: New search query. Leave empty to keep current.
            name: New name. Leave empty to keep current.
            description: New description. Leave empty to keep current.
            time_range: New relative time range: a single offset ("-16m")
                        or the bounded form "-FROM..-TO" ("-20m..-5m") to
                        end the window before now and absorb ingestion lag
                        (see api-gotchas § Bounded time windows). Leave
                        empty to keep current.
            cron_expression: New cron expression. Leave empty to keep current.
            timezone: New timezone. Leave empty to keep current.
            email_recipients: New comma-separated email addresses for email
                              notifications. Only applies when the scheduled
                              search uses email notification type. Leave empty
                              to keep current.
            email_subject: New email subject line. Supports Sumo template
                           variables like {{SearchName}}. Only applies when
                           the scheduled search uses email notification type.
                           Leave empty to keep current.
            enabled: Tri-state schedule toggle. Default None preserves the
                     current state. False drops the search's schedule
                     entirely — the saved search and its query are kept, but
                     no further runs fire (use this to pause alerts without
                     losing the query/description/parent folder). True is
                     valid only when the search currently has a schedule;
                     it is a no-op assertion. Sumo's sync API has no native
                     "disabled schedule" state, so re-enabling a disabled
                     search means recreating its schedule via
                     create_scheduled_search (cron, notification config,
                     etc.) — those fields are NOT preserved when disabling.
                     Schedule-only knobs (cron_expression, timezone,
                     email_recipients, email_subject) cannot be combined
                     with enabled=False.
        """
        logger.info(
            "update_scheduled_search: instance=%s, id=%s, enabled=%s",
            instance, content_id, enabled,
        )
        safe_id(content_id, "content_id")
        if enabled is False and (
            cron_expression or timezone or email_recipients or email_subject
        ):
            return format_response(
                status="error",
                message=(
                    "enabled=False drops the schedule from the saved search, "
                    "so cron_expression, timezone, email_recipients, and "
                    "email_subject cannot be combined with it — those fields "
                    "would be silently discarded. Disable in one call, then "
                    "re-create the schedule with create_scheduled_search "
                    "when ready."
                ),
            )
        # 1. Export current definition
        resp = await request(instance, "POST", f"/v2/content/{content_id}/export")
        ensure_success(resp)
        job_id = resp.json().get("id", "")
        if not job_id:
            return format_response(status="error", message="No job id returned from export")

        status_data = await wait_for_content_job(
            instance, f"/v2/content/{content_id}/export/{job_id}/status",
            what=f"Export job {job_id}", fetch=request_json,
        )
        st = status_data.get("status", "")
        if st == "Failed":
            return format_response(
                status="error",
                message=f"Export failed: {json.dumps(status_data)}",
            )
        if st == "Timeout":
            return format_response(status="error", message="Export timed out")

        definition = await request_json(
            instance, "GET",
            f"/v2/content/{content_id}/export/{job_id}/result",
        )
        original_name = definition.get("name", "")

        # 2. Apply changes
        # Normalize searchSchedule once — the export may omit it or carry an
        # explicit null, and every schedule-mutation branch below writes
        # into it.
        had_schedule = isinstance(definition.get("searchSchedule"), dict)
        if enabled is True and not had_schedule:
            return format_response(
                status="error",
                message=(
                    "Cannot re-enable a saved search that has no stored "
                    "schedule — Sumo's sync API does not retain the prior "
                    "cron/notification config when a schedule is dropped. "
                    "Recreate the schedule with create_scheduled_search."
                ),
            )
        schedule = definition.get("searchSchedule")
        if not isinstance(schedule, dict):
            schedule = {}
            definition["searchSchedule"] = schedule
        if name:
            definition["name"] = name
        if description:
            definition["description"] = description
        if query:
            definition["search"]["queryText"] = query
        if time_range:
            default_tr, displayable_tr, parseable_tr = _build_time_range_fields(time_range)
            definition["search"]["defaultTimeRange"] = default_tr
            schedule["displayableTimeRange"] = displayable_tr
            schedule["parseableTimeRange"] = parseable_tr
        if cron_expression:
            if (cron_err := _quartz_cron_error(cron_expression)) is not None:
                return format_response(status="error", message=cron_err)
            schedule["cronExpression"] = cron_expression
        if timezone:
            schedule["timeZone"] = timezone
        if email_recipients or email_subject:
            notification = schedule.get("notification") or {}
            task_type = notification.get("taskType", "")
            if task_type != "EmailSearchNotificationSyncDefinition":
                return format_response(
                    status="error",
                    message=f"email_recipients/email_subject only apply to email notifications, but this search uses {task_type}.",
                )
            if email_recipients:
                notification["toList"] = [
                    addr.strip() for addr in email_recipients.split(",")
                    if addr.strip()
                ]
            if email_subject:
                notification["subjectTemplate"] = email_subject
        if enabled is False:
            # Drop the schedule entirely — Sumo's sync schema makes
            # searchSchedule optional on SavedSearchWithScheduleSyncDefinition,
            # and any of the schedule-mutation branches above wrote into a
            # dict we no longer want sent.
            definition.pop("searchSchedule", None)

        # 3. Resolve the original item's parent folder so the re-import
        # lands where the search currently lives, not the personal folder.
        folder_id = ""
        folder_error: str | None = None
        try:
            path_data = await request_json(
                instance, "GET", f"/v2/content/{content_id}/path",
            )
            full_path = path_data.get("path", "") or ""
            parent_path = full_path.rsplit("/", 1)[0]
            if parent_path:
                parent_data = await request_json(
                    instance, "GET", "/v2/content/path",
                    params={"path": parent_path},
                )
                folder_id = parent_data.get("id", "")
        except Exception as e:
            logger.warning("Could not resolve parent folder of %s: %s", content_id, e)
            folder_error = str(e)
        if not folder_id:
            # Fail closed. An overwrite import only replaces an item of the
            # same name INSIDE the target folder, so importing into the
            # personal folder left a second copy there while the original
            # kept its schedule and kept firing — and reported success
            # (2026-09-03 review). Nothing has been written at this point.
            return format_response(
                status="error",
                message=(
                    f"Could not resolve the parent folder of {content_id} "
                    f"({folder_error or 'the path lookup returned no parent'}) — "
                    f"refusing to import the modified definition anywhere else. "
                    f"Nothing was changed. Retry, or check the content ID and the "
                    f"API key's content permissions."
                ),
            )

        # 4. Import the modified definition with overwrite, so an unchanged
        # name replaces the original instead of creating a duplicate.
        resp = await request(
            instance, "POST",
            f"/v2/content/folders/{folder_id}/import",
            params={"overwrite": "true"},
            json=definition,
        )
        ensure_success(resp)
        import_job_id = resp.json().get("id", "")

        result = await _poll_import_job(instance, folder_id, import_job_id)
        status = result.get("status", "Unknown")

        if status not in ("Success", "PartialSuccess"):
            logger.error("Re-import failed for %s: %s", content_id, result)
            return format_response(
                status="error",
                message=f"Import failed: {json.dumps(result)}. Original content {content_id} was NOT deleted.",
            )

        # 5. If the search was renamed, the overwrite import cannot have
        # replaced the original (names differ) — delete the old copy.
        renamed = bool(name) and name != original_name
        delete_error: str | None = None
        if renamed:
            try:
                resp = await request(instance, "DELETE", f"/v2/content/{content_id}/delete")
                ensure_success(resp)
                logger.info("Deleted old content %s after rename", content_id)
            except Exception as del_err:
                delete_error = str(del_err)
                logger.warning("New content imported but failed to delete old %s: %s", content_id, del_err)

        logger.info("Scheduled search updated: old=%s", content_id)
        notes = ["The content ID may have changed — re-list the folder to get the new ID."]
        if query and (schedule.get("notification") or {}).get("taskType") == "CseSignalNotificationSyncDefinition":
            notes.extend(_cse_signal_query_warnings(query))
        if delete_error:
            return format_response(
                status="partial",
                data={
                    "import_result": result,
                    "notes": notes,
                    "warning": (
                        f"New content was imported successfully, but the old content "
                        f"({content_id}) could not be deleted after the rename: "
                        f"{delete_error}. Two copies may exist — delete the old one "
                        f"manually."
                    ),
                },
                message=(
                    f"Scheduled search updated but old content {content_id} "
                    f"could not be deleted. Manual cleanup may be needed."
                ),
            )
        return format_response(
            data={"import_result": result, "notes": notes},
            message=(
                f"Scheduled search updated (import status: {status}). "
                + " ".join(notes)
            ),
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_connections(instance: str) -> str:
        """[READ] List all webhook connections.

        Connections are used as notification targets for scheduled searches
        and monitors. Returns connection IDs needed for create_scheduled_search.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        result = await paginate_token(
            instance, "/v1/connections", items_key="data", page_size=100, max_items=1000,
        )
        connections = result.items
        return format_response(
            data={"connections": connections, "count": len(connections), "truncated": result.truncated},
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @write_tool
    async def create_webhook_connection(
        instance: str,
        name: str,
        url: str,
        description: str = "",
        custom_headers: str = "{}",
        default_payload: str = "",
    ) -> str:
        """[WRITE] Create a webhook connection for use with scheduled searches. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            name: Name for the connection.
            url: The webhook URL (e.g. an HTTP Source endpoint URL).
            description: Description. Optional.
            custom_headers: JSON object of custom headers to send. Default "{}".
            default_payload: Default JSON payload template. Optional.
        """
        logger.info("create_webhook_connection: instance=%s, name=%r", instance, name)
        parsed_headers = json.loads(custom_headers)
        if isinstance(parsed_headers, dict):
            header_array = [{"name": k, "value": v} for k, v in parsed_headers.items()]
        else:
            header_array = parsed_headers
        body: dict[str, Any] = {
            "type": "WebhookDefinition",
            "name": name,
            "description": description,
            "url": url,
            "headers": [],
            "customHeaders": header_array,
            "defaultPayload": default_payload,
            "webhookType": "Webhook",
        }
        resp = await request(
            instance, "POST", "/v1/connections",
            json=body,
        )
        ensure_success(resp)
        data = resp.json()
        conn_id = data.get("id", "unknown")
        logger.info("Webhook connection %r created (id=%s)", name, conn_id)
        return format_response(
            data=data,
            message=f"Webhook connection '{name}' created (id={conn_id}).",
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def export_content(instance: str, content_id: str) -> str:
        """[READ] Export a content item as JSON via the async export API.

        Starts an export job, polls to completion, and returns the content
        definition (e.g. a scheduled search's full SyncDefinition).

        Args:
            instance: Name of the registered Sumo Logic instance.
            content_id: The content item's ID.
        """
        logger.info("export_content: instance=%s, id=%s", instance, content_id)
        safe_id(content_id, "content_id")
        resp = await request(
            instance, "POST", f"/v2/content/{content_id}/export",
        )
        ensure_success(resp)
        job_id = resp.json().get("id", "")
        if not job_id:
            return format_response(status="error", message="No job id returned from export")

        status_data = await wait_for_content_job(
            instance, f"/v2/content/{content_id}/export/{job_id}/status",
            what=f"Export job {job_id}", fetch=request_json,
        )
        st = status_data.get("status", "")
        if st == "Failed":
            return format_response(
                status="error",
                message=f"Export job {st}: {json.dumps(status_data)}",
            )
        if st == "Timeout":
            return format_response(status="error", message=status_data["message"])

        result = await request_json(
            instance, "GET",
            f"/v2/content/{content_id}/export/{job_id}/result",
        )
        return format_response(data=result)

    @mcp.tool()
    @tool_safe
    @write_tool
    async def delete_content(
        instance: str,
        content_id: str,
        instances: str = "",
    ) -> str:
        """[WRITE] Delete a content item (scheduled search, dashboard, etc.) by ID.

        Requires Teams approval.

        IMPORTANT: Content IDs are NOT portable across instances — the same
        hex ID may point at a different item elsewhere. The item's content
        path is resolved on every target before the approval card is sent
        (so the approver sees what the ID names), a fan-out is refused when
        the ID names different paths across targets, and the path is
        re-verified immediately before each delete; an item that vanished
        while the card waited reports a no-op.

        Args:
            instance: Name of the registered Sumo Logic instance.
            content_id: The content item's ID.
            instances: Comma-separated instance names, or "all". One approval
                card gates the fan-out across every listed instance.
        """
        safe_id(content_id, "content_id")
        target_names = _resolve_targets(instance, instances)
        fetch_path = label_fetcher(f"/v2/content/{content_id}/path", label_content_path)
        what = f"content {content_id}"

        # Identity capture on EVERY target before the card, single-instance
        # included: the approver sees which item the ID names, a fan-out is
        # refused when the ID names different paths across targets, and the
        # apply-time re-check guards the human-paced wait.
        approved_paths, ident_error = await capture_identities(
            target_names, fetch_path, what=what, must_agree=True,
        )
        if ident_error:
            return format_response(status="error", message=ident_error)
        expected_path = approved_paths[target_names[0]]

        async def _apply_one(name: str) -> dict[str, Any]:
            noop = await verify_identity(
                name, fetch_path, approved_paths[name], what=what,
                tool_name="delete_content", vanished_is_noop=True,
            )
            if noop is not None:
                return noop
            resp = await request(name, "DELETE", f"/v2/content/{content_id}/delete")
            ensure_success(resp)
            logger.info("Content %s ('%s') deleted on %s", content_id, expected_path, name)
            return {"status": "success", "path": expected_path}

        return await multi_instance_write(
            tool_name="delete_content",
            action_summary=f"delete_content({content_id} '{expected_path}')",
            parameters={
                "content_id": content_id, "path": expected_path,
                "instances": target_names,
            },
            target_names=target_names,
            apply_one=_apply_one,
            response_extras={"content_id": content_id},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_personal_folder(instance: str) -> str:
        """[READ] List contents of the API user's personal folder.

        Useful for finding scheduled searches and other content items
        created via the API.

        Args:
            instance: Name of the registered Sumo Logic instance.
        """
        data = await request_json(instance, "GET", "/v2/content/folders/personal")
        children = data.get("children", [])
        items = []
        for child in children:
            items.append({
                "id": child.get("id"),
                "name": child.get("name"),
                "itemType": child.get("itemType"),
                "createdAt": child.get("createdAt"),
                "modifiedAt": child.get("modifiedAt"),
            })
        return format_response(
            data={"folder_id": data.get("id"), "items": items, "count": len(items)},
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_folder(
        instance: str,
        folder_id: str,
        admin_mode: bool = False,
    ) -> str:
        """[READ] List contents of a content library folder by ID.

        Returns the folder metadata and its children (subfolders,
        dashboards, searches, etc.).

        Use folder_id="adminRecommended" or "global" to list the
        corresponding system folder (resolves the real ID automatically;
        adminRecommended implies admin_mode).

        Args:
            instance: Name of the registered Sumo Logic instance.
            folder_id: The folder's content ID, or "adminRecommended"/"global".
            admin_mode: Send the isAdminMode header — needed to read folders
                owned by other users (e.g. inside Admin Recommended), but
                returns 403 for API keys without the Content Admin role.
                Default False.
        """
        if folder_id in _ASYNC_FOLDER_PATHS:
            admin_mode = admin_mode or folder_id == "adminRecommended"
            folder_id = await _resolve_async_folder_id(instance, folder_id)
        else:
            safe_id(folder_id, "folder_id")

        headers = {"isAdminMode": "true"} if admin_mode else {}
        data = await request_json(
            instance, "GET", f"/v2/content/folders/{folder_id}",
            headers=headers,
        )
        children = data.get("children", [])
        items = []
        for child in children:
            items.append({
                "id": child.get("id"),
                "name": child.get("name"),
                "itemType": child.get("itemType"),
                "parentId": child.get("parentId"),
                "createdAt": child.get("createdAt"),
                "createdBy": child.get("createdBy"),
            })
        return format_response(
            data={
                "folder_id": data.get("id"),
                "name": data.get("name"),
                "parentId": data.get("parentId"),
                "items": items,
                "count": len(items),
            },
        )

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("folder_id", "/v2/content/{folder_id}/path", label_content_path, skip_values=("personal",))
    @write_tool
    async def import_content(
        instance: str,
        folder_id: str,
        content: str,
        admin_mode: bool = False,
    ) -> str:
        """[WRITE] Import a content definition into a target folder. Requires confirmation before execution.

        Imports a SyncDefinition (folder, dashboard, search, etc.) into
        the specified folder using the async content import API.

        Use folder_id="adminRecommended" to import into the system Admin
        Recommended folder (resolves the real ID automatically).

        Args:
            instance: Name of the registered Sumo Logic instance.
            folder_id: Target folder ID, or "adminRecommended"/"global".
            content: JSON string of the SyncDefinition to import. Must include
                     a "type" discriminator: "SavedSearchWithScheduleSyncDefinition",
                     "DashboardSyncDefinition", or "FolderSyncDefinition".
                     Use export_content to get an importable definition.
            admin_mode: Set true when importing into Admin Recommended.
        """
        logger.info("import_content: instance=%s, folder=%s", instance, folder_id)
        definition = json.loads(content)

        if folder_id in _ASYNC_FOLDER_PATHS:
            admin_mode = folder_id == "adminRecommended"
            folder_id = await _resolve_async_folder_id(instance, folder_id)
            logger.info("Resolved folder ID on %s: %s", instance, folder_id)
        else:
            safe_id(folder_id, "folder_id")

        headers = {"isAdminMode": "true"} if admin_mode else {}
        resp = await request(
            instance, "POST",
            f"/v2/content/folders/{folder_id}/import",
            json=definition, headers=headers,
        )
        ensure_success(resp)
        job_id = resp.json().get("id", "")
        if not job_id:
            return format_response(
                status="error", message="No job id returned from import",
            )
        result = await _poll_import_job(instance, folder_id, job_id)
        status = result.get("status", "Unknown")
        logger.info("import_content %s: %s", instance, status)
        return format_response(
            data=result,
            message=f"Import {status.lower()} on {instance}.",
        )
