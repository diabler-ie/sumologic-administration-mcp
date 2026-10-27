"""Approval status tools."""

from __future__ import annotations

import json
import os
from typing import Any

from mcp.server.fastmcp import FastMCP

from ..approval import _signal_file_path, pending_approvals
from ..util import format_response, tool_safe


_REDACTED_NOTE = (
    "[REDACTED — served once by check_approval_status; the secret is not "
    "recoverable from the server. Rotate the key if it was not captured.]"
)


def _redact_served_secrets(action_result: Any) -> None:
    """Scrub a minted access-key secret from the in-memory entry after it
    has been served once. Entries otherwise live 24h in pending_approvals
    and every later check_approval_status call would re-serve the secret."""
    if not isinstance(action_result, dict):
        return
    key_obj = action_result.get("access_key")
    if isinstance(key_obj, dict) and key_obj.get("key") and not str(key_obj["key"]).startswith("[REDACTED"):
        key_obj["key"] = _REDACTED_NOTE


def register_tools(mcp: FastMCP) -> None:

    @mcp.tool()
    @tool_safe
    async def check_approval_status(correlation_id: str) -> str:
        """[READ] Check the status of a pending approval request.

        Returns the current state: pending, approved (and whether the action
        executed), declined, timed out, or errored. If the in-memory entry is
        gone (e.g. the server restarted), falls back to the on-disk signal
        file the approval thread writes on completion.

        Args:
            correlation_id: The correlation ID returned by the original tool call.
        """
        entry = pending_approvals.get(correlation_id)
        if not entry:
            # Server may have restarted since the approval was submitted —
            # the background thread writes a signal file on completion, so
            # fall back to that before declaring the approval unknown.
            signal_path = _signal_file_path(correlation_id)
            if os.path.exists(signal_path):
                try:
                    with open(signal_path) as f:
                        signal = json.load(f)
                except (OSError, ValueError) as e:
                    return format_response(
                        status="error",
                        message=(
                            f"Signal file for correlation_id '{correlation_id}' "
                            f"exists but could not be read: {e}"
                        ),
                    )
                return format_response(
                    data=signal,
                    message=(
                        "Approval state recovered from the signal file (the "
                        "in-memory entry was lost, likely due to a server restart)."
                    ),
                )
            return format_response(
                status="error",
                message=(
                    f"No pending approval found for correlation_id "
                    f"'{correlation_id}' and no signal file exists. If the "
                    f"server restarted while this approval was pending, the "
                    f"pending action was ABANDONED — a decision made on the "
                    f"Teams card after a restart is never executed. Verify "
                    f"the operation did not apply, then re-run the tool to "
                    f"get a fresh card."
                ),
            )

        if entry.get("error"):
            return format_response(
                status="error",
                message=f"Approval workflow error: {entry['error']}",
                data={"correlation_id": correlation_id},
            )

        approval = entry.get("approval_result")
        if approval is None:
            return format_response(
                data={"correlation_id": correlation_id, "status": "pending"},
                message="Approval is still pending — waiting for a response in Teams.",
            )

        action_result = entry.get("action_result")
        payload = format_response(
            data={
                "correlation_id": correlation_id,
                "approval": approval,
                "action_result": action_result,
            },
            message=action_result.get("message", "Unknown state.") if action_result else "Approval received, action in progress.",
        )
        # The serialized payload above still carries the secret; the entry
        # is scrubbed so it is served exactly once. (The 0600 signal file
        # written for the watch_command keeps its copy until swept.)
        _redact_served_secrets(action_result)
        return payload
