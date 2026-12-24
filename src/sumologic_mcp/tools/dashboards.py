"""Dashboard management tools."""

from __future__ import annotations

import asyncio
import json
import logging
import re

from mcp.server.fastmcp import FastMCP

from ..client import request, request_json, paginate_token
from ..content_jobs import wait_for_content_job
from ..cache import store_and_profile
from ..util import format_response, safe_id, tool_safe, write_tool
from ..util import identity_guard, label_content_path, label_title
from ..multi import multi_instance
from ..approval import confirm_with_user

logger = logging.getLogger(__name__)


# Allowed refreshInterval values per the v2 DashboardRequest schema — the
# API rejects anything else, so catch it client-side with a legible error.
_REFRESH_INTERVALS = {0, 30, 60, 120, 300, 900, 1800, 3600, 7200, 86400}

_RELATIVE_TIME_RE = re.compile(r"^-\d+[smhdw]$")


def _build_time_range(value: str) -> dict:
    """Build the mandatory dashboard-level ResolvableTimeRange.

    Accepts a relative literal ("-24h", "-90d") or a full ResolvableTimeRange
    JSON object for absolute/bounded ranges.
    """
    v = value.strip()
    if v.startswith("{"):
        try:
            return json.loads(v)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"time_range looks like a JSON object but does not parse ({exc})."
            ) from None
    if _RELATIVE_TIME_RE.match(v):
        return {
            "type": "BeginBoundedTimeRange",
            "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": v},
        }
    raise ValueError(
        f'time_range {v!r} — pass a relative literal like "-24h" or "-90d" '
        f"(units s/m/h/d/w), or a full ResolvableTimeRange JSON object."
    )


def _normalize_boundary_blanks(body: dict) -> list[str]:
    """Null out RelativeTimeRangeBoundary ``to`` entries with a blank relativeTime.

    Legacy dashboards (2024-era installs) carry
    ``timeRange.to == {"type": "RelativeTimeRangeBoundary", "relativeTime": ""}``.
    GET returns that shape and the UI renders it, but PUT/POST of the same
    body — even byte-identical — fails with an opaque 500 internal.error, so
    GET-modify-PUT round-trips break on untouched dashboards. ``to: null``
    has identical "until now" semantics and round-trips fine (verified live
    2026-09-02 on 13 fleet dashboards; see api_gotchas.md "Dashboards API
    (v2)"). Checks the dashboard-level timeRange and each panel's optional
    timeRange. Returns the paths normalized so callers can surface the
    fix-up instead of applying it silently.
    """
    fixed: list[str] = []

    def fix(container: dict, path: str) -> None:
        time_range = container.get("timeRange")
        if not isinstance(time_range, dict):
            return
        to = time_range.get("to")
        # An Epoch/Iso8601 boundary has no relativeTime key — the "x"
        # default keeps those untouched; only a present-but-blank value fixes.
        if isinstance(to, dict) and not str(to.get("relativeTime", "x")).strip():
            time_range["to"] = None
            fixed.append(path)

    fix(body, "timeRange")
    for i, panel in enumerate(body.get("panels") or []):
        if isinstance(panel, dict):
            fix(panel, f"panels[{i}].timeRange")
    return fixed


def _build_layout(layout: str, panel_keys: list[str]) -> dict | None:
    """Build the v2 layout object, defaulting to a stacked full-width grid.

    v2 panels do NOT carry position — layout lives in a separate
    ``layout.layoutStructures`` list keyed by panel key, and each entry's
    ``structure`` is a *stringified* JSON object. Structures passed as
    objects are stringified here; a key mismatch between panels and layout
    is an error because unmatched panels silently don't render.
    """
    if not layout.strip():
        if not panel_keys:
            return None
        return {
            "layoutType": "Grid",
            "layoutStructures": [
                {
                    "key": key,
                    "structure": json.dumps(
                        {"height": 6, "width": 24, "x": 0, "y": i * 6}
                    ),
                }
                for i, key in enumerate(panel_keys)
            ],
        }

    try:
        layout_obj = json.loads(layout)
    except json.JSONDecodeError as exc:
        raise ValueError(f"layout does not parse as JSON ({exc}).") from None

    mismatch = _layout_key_mismatch(panel_keys, layout_obj)
    if mismatch:
        raise ValueError(mismatch)
    for s in layout_obj.get("layoutStructures") or []:
        if isinstance(s.get("structure"), dict):
            s["structure"] = json.dumps(s["structure"])
    return layout_obj


def _layout_key_mismatch(panel_keys: list[str], layout_obj: dict | None) -> str | None:
    """Describe any panel/layout key mismatch, or None when every panel has a structure.

    The API accepts a dashboard whose panel keys and layoutStructures keys
    disagree, and the unmatched panels simply never render (api_gotchas.md
    "Panel layout is NOT part of the panel objects"). Shared by create (via
    _build_layout) and update, which merges caller-supplied panels/layout
    onto the current body before PUT.
    """
    structures = (layout_obj or {}).get("layoutStructures", []) or []
    structure_keys: set[str] = set()
    for i, structure in enumerate(structures):
        key = structure.get("key") if isinstance(structure, dict) else None
        if not isinstance(key, str) or not key:
            return f"layout/panel key mismatch — layoutStructures[{i}].key must be a nonempty string."
        structure_keys.add(key)
    panel_key_set = set(panel_keys)
    missing = panel_key_set - structure_keys
    extra = structure_keys - panel_key_set
    if not (missing or extra):
        return None
    return (
        f"layout/panel key mismatch — panels without a layout structure "
        f"silently don't render. Panels missing from layout: "
        f"{sorted(missing)}; layout keys with no panel: {sorted(extra)}."
    )


async def _get_async_folder_dashboards(
    instance: str, folder_path: str, label: str,
    admin_mode: bool = False,
) -> tuple[list[dict], list[str]]:
    """Fetch dashboards from an async content folder endpoint.

    Works with /v2/content/folders/adminRecommended,
    /v2/content/folders/global, etc.

    Returns (dashboards, errors). Failures are collected as error strings
    instead of swallowed, so callers can distinguish auth/permission
    problems from "no library dashboards".
    """
    errors: list[str] = []
    headers = {"isAdminMode": "true"} if admin_mode else {}
    try:
        resp = await request(
            instance, "GET", f"/v2/content/folders/{folder_path}",
            headers=headers,
        )
        if resp.status_code >= 400:
            errors.append(
                f"{label} folder not accessible on {instance} "
                f"(HTTP {resp.status_code}): {resp.text[:200]}"
            )
            return [], errors

        job_id = resp.json().get("id", "")
        if not job_id:
            errors.append(f"{label} folder job returned no job ID on {instance}")
            return [], errors

        status_data = await wait_for_content_job(
            instance, f"/v2/content/folders/{folder_path}/{job_id}/status",
            what=f"{label} folder job", fetch=request_json,
        )
        st = status_data.get("status", "")
        if st == "Failed":
            logger.warning("%s job failed on %s", label, instance)
            errors.append(f"{label} folder job failed on {instance}")
            return [], errors
        if st == "Timeout":
            logger.warning("%s job timed out on %s", label, instance)
            errors.append(f"{label} folder job timed out on {instance}")
            return [], errors

        folder_data = await request_json(
            instance, "GET",
            f"/v2/content/folders/{folder_path}/{job_id}/result",
        )

        dashboards: list[dict] = []
        await _walk_folder(
            instance, folder_data.get("children", []), dashboards, errors,
            admin_mode=admin_mode,
        )
        return dashboards, errors
    except Exception as e:
        errors.append(f"{label} folder fetch failed on {instance}: {e}")
        return [], errors


async def _walk_folder(
    instance: str,
    children: list[dict],
    dashboards: list[dict],
    errors: list[str],
    depth: int = 0,
    admin_mode: bool = False,
) -> None:
    """Recursively collect Dashboard items from content folder children.

    Library entries are content items, not Dashboard API objects — they get
    ``id: None`` (the content library hex ID lands in ``contentId`` and is
    NOT usable with get_dashboard).
    """
    if depth > 3:
        if children:
            warning = "Dashboard folder depth limit reached. Deeper items were skipped."
            if warning not in errors:
                errors.append(warning)
        return
    headers = {"isAdminMode": "true"} if admin_mode else {}
    for child in children:
        item_type = child.get("itemType", "")
        if item_type == "Dashboard":
            dashboards.append({
                "title": child.get("name", ""),
                "id": None,
                "contentId": child.get("id", ""),
                "folderId": child.get("parentId", ""),
                "description": child.get("description", ""),
            })
        elif item_type == "Folder":
            folder_id = child.get("id", "")
            if folder_id:
                try:
                    subfolder = await request_json(
                        instance, "GET",
                        f"/v2/content/folders/{folder_id}",
                        headers=headers,
                    )
                    await _walk_folder(
                        instance, subfolder.get("children", []),
                        dashboards, errors, depth + 1, admin_mode=admin_mode,
                    )
                except Exception as e:
                    logger.debug(
                        "Could not read subfolder %s on %s", folder_id, instance,
                    )
                    errors.append(
                        f"Could not read subfolder {folder_id} "
                        f"({child.get('name', '')}) on {instance}: {e}"
                    )


async def _get_library_dashboards(instance: str) -> tuple[list[dict], list[str]]:
    """Fetch dashboards from Admin Recommended and Global folders.

    Returns (dashboards, errors) — per-source errors are collected so the
    caller can surface them as a warning.
    """
    (admin_rec, admin_errors), (global_lib, global_errors) = await asyncio.gather(
        _get_async_folder_dashboards(
            instance, "adminRecommended", "Admin Recommended",
            admin_mode=True,
        ),
        _get_async_folder_dashboards(
            instance, "global", "Global",
            admin_mode=False,
        ),
    )
    seen: set[str] = set()
    merged: list[dict] = []
    for dash in admin_rec + global_lib:
        cid = dash.get("contentId", "")
        if cid and cid not in seen:
            seen.add(cid)
            merged.append(dash)
    return merged, admin_errors + global_errors


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def list_dashboards(
        instance: str,
        max_results: int = 500,
    ) -> str:
        """[READ] List all dashboards with auto-pagination.

        Includes dashboards from the Dashboard API, Admin Recommended,
        and Global content folders.

        NOTE: Entries discovered via the library folders (Admin Recommended /
        Global) are content items, not Dashboard API objects — they have
        `id: null` and carry the content library hex ID in `contentId`,
        which is NOT usable with get_dashboard. Folder read failures are
        surfaced in a `warning` field instead of being silently dropped.

        Args:
            instance: Name of the registered Sumo Logic instance.
            max_results: Max dashboards to return. Default 500.
        """
        api_result, (library_dashboards, library_errors) = await asyncio.gather(
            # /v2/dashboards is token-paginated (limit + token; no offset).
            # Paging it by offset re-fetched the first page until max_results
            # once an org had more than 50 dashboards (2026-09-03 review).
            paginate_token(
                instance, "/v2/dashboards",
                items_key="dashboards", page_size=50, max_items=max_results,
            ),
            _get_library_dashboards(instance),
        )

        all_items = list(api_result.items)

        existing_content_ids = {
            item.get("contentId") for item in all_items if item.get("contentId")
        }
        for dash in library_dashboards:
            if dash.get("contentId") not in existing_content_ids:
                all_items.append(dash)

        truncated = api_result.truncated
        if max_results and len(all_items) > max_results:
            all_items = all_items[:max_results]
            truncated = True

        extra = None
        if library_errors:
            extra = {
                "warning": (
                    "Some library folders could not be fully read — library "
                    "dashboards may be missing: " + "; ".join(library_errors)
                ),
            }
        return store_and_profile(
            all_items, f"dashboards:{instance}", truncated=truncated,
            extra=extra,
        )

    @mcp.tool()
    @tool_safe
    @multi_instance
    async def get_dashboard(instance: str, dashboard_id: str) -> str:
        """[READ] Get dashboard details including panels and queries.

        Args:
            instance: Name of the registered Sumo Logic instance.
            dashboard_id: The dashboard's ID.
        """
        safe_id(dashboard_id, "dashboard_id")
        data = await request_json(instance, "GET", f"/v2/dashboards/{dashboard_id}")
        return format_response(data=data)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("folder_id", "/v2/content/{folder_id}/path", label_content_path, skip_values=("personal",))
    @write_tool
    async def create_dashboard(
        instance: str,
        title: str,
        panels: str = "[]",
        description: str = "",
        time_range: str = "-24h",
        layout: str = "",
        refresh_interval: int = 0,
        folder_id: str = "",
        theme: str = "",
    ) -> str:
        """[WRITE] Create a new dashboard (v2 API). Requires confirmation before execution.

        The v2 API requires a dashboard-level time range, and panel layout is
        NOT part of the panel objects — it lives in a separate layout object
        keyed by panel key. When `layout` is omitted, panels are auto-stacked
        full-width in order.

        Args:
            instance: Name of the registered Sumo Logic instance.
            title: Dashboard title (max 255 chars).
            panels: JSON array of v2 panel objects. Each needs "key" (unique
                string), "title", "panelType" ("SumoSearchPanel" or
                "TextPanel"). SumoSearchPanel adds "queries" (array of
                {"queryKey", "queryType": "Logs"|"Metrics", "queryString"})
                and optionally "visualSettings" (STRINGIFIED JSON, e.g.
                "{\\"general\\":{\\"mode\\":\\"timeSeries\\",\\"type\\":\\"line\\"}}").
                TextPanel adds "text" (markdown). Panels carry NO position —
                that goes in `layout`. Default "[]".
            description: Optional description.
            time_range: Dashboard-level default time range (required by the
                API). Relative literal like "-24h"/"-90d" (units s/m/h/d/w),
                or a full ResolvableTimeRange JSON object. Default "-24h".
            layout: Optional layout JSON: {"layoutType": "Grid",
                "layoutStructures": [{"key": <panel key>, "structure":
                "{\\"height\\":6,\\"width\\":12,\\"x\\":0,\\"y\\":0}"}]}.
                Grid is 24 units wide; "structure" may be passed as an object
                (it is stringified automatically). Keys must match panel keys
                exactly — unmatched panels would silently not render, so a
                mismatch is an error. Empty = auto-stack panels full-width.
            refresh_interval: Auto-refresh in seconds. One of 0, 30, 60, 120,
                300, 900, 1800, 3600, 7200, 86400. Default 0 (no refresh).
            folder_id: Optional content folder ID to save the dashboard in.
                Default: the API account's personal folder.
            theme: Optional "Light" or "Dark". API default is Light.
        """
        logger.info("create_dashboard: instance=%s, title=%r", instance, title)
        try:
            panels_list = json.loads(panels)
        except json.JSONDecodeError as exc:
            raise ValueError(f"panels does not parse as JSON ({exc}).") from None
        if not isinstance(panels_list, list):
            raise ValueError("panels must be a JSON array of panel objects.")
        keyless = [i for i, p in enumerate(panels_list) if not p.get("key")]
        if keyless:
            raise ValueError(
                f"panels at index(es) {keyless} have no \"key\" — every panel "
                f"needs a unique key (it links the panel to its layout entry)."
            )
        if refresh_interval not in _REFRESH_INTERVALS:
            raise ValueError(
                f"refresh_interval {refresh_interval} — must be one of "
                f"{sorted(_REFRESH_INTERVALS)}."
            )
        if theme and theme.lower() not in ("light", "dark"):
            raise ValueError(f'theme {theme!r} — must be "Light" or "Dark".')

        body: dict = {
            "title": title,
            "description": description,
            "refreshInterval": refresh_interval,
            "timeRange": _build_time_range(time_range),
            "panels": panels_list,
        }
        layout_obj = _build_layout(layout, [p["key"] for p in panels_list])
        if layout_obj is not None:
            body["layout"] = layout_obj
        if folder_id:
            safe_id(folder_id, "folder_id")
            body["folderId"] = folder_id
        if theme:
            body["theme"] = theme.capitalize()

        normalized = _normalize_boundary_blanks(body)

        data = await request_json(instance, "POST", "/v2/dashboards", json=body)
        did = data.get("id", "unknown")
        logger.info("Dashboard %r created (id=%s)", title, did)
        message = f"Dashboard '{title}' created (id={did})."
        if normalized:
            message += (
                f" Normalized blank-relativeTime 'to' boundary to null at "
                f"{', '.join(normalized)} (legacy GET shape that the write "
                f"API rejects with 500; semantics unchanged)."
            )
        return format_response(data=data, message=message)

    @mcp.tool()
    @tool_safe
    @confirm_with_user
    @multi_instance
    @identity_guard("dashboard_id", "/v2/dashboards/{dashboard_id}", label_title)
    @write_tool
    async def update_dashboard(
        instance: str,
        dashboard_id: str,
        updates: str,
    ) -> str:
        """[WRITE] Update an existing dashboard. Requires confirmation before execution.

        Args:
            instance: Name of the registered Sumo Logic instance.
            dashboard_id: The dashboard's ID.
            updates: JSON string of fields to update. Key fields: "title",
                "description", "theme", "refreshInterval", "timeRange",
                "panels" (array of panel objects), "layout", "variables".
                Example: '{"title": "New Title"}'.
        """
        logger.info("update_dashboard: instance=%s, dashboard_id=%s", instance, dashboard_id)
        safe_id(dashboard_id, "dashboard_id")
        current = await request_json(instance, "GET", f"/v2/dashboards/{dashboard_id}")
        parsed_updates = json.loads(updates)
        current.update(parsed_updates)
        if "panels" in parsed_updates or "layout" in parsed_updates:
            # Either side changing can orphan a panel; the API will not say so.
            panel_keys = [
                str(p.get("key", "")) for p in (current.get("panels") or [])
                if isinstance(p, dict)
            ]
            mismatch = _layout_key_mismatch(panel_keys, current.get("layout"))
            if mismatch:
                return format_response(
                    status="error",
                    message=f"{mismatch} Nothing was written — supply matching panels and layout together.",
                )
        normalized = _normalize_boundary_blanks(current)
        data = await request_json(
            instance, "PUT", f"/v2/dashboards/{dashboard_id}", json=current
        )
        logger.info("Dashboard %s updated", dashboard_id)
        message = "Dashboard updated."
        if normalized:
            message += (
                f" Normalized blank-relativeTime 'to' boundary to null at "
                f"{', '.join(normalized)} (legacy GET shape that PUT rejects "
                f"with 500; semantics unchanged)."
            )
        return format_response(data=data, message=message)
