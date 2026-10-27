"""Human approval workflow for sensitive tool operations.

Routes [WRITE] tool calls through an Azure Logic Apps approval workflow that
posts a Teams card to the approvers. The tool returns immediately with a
``correlation_id`` and a ``watch_command``; a background task on the
server's event loop waits for the approval, executes the action if
approved, and writes a signal file the watcher picks up.

Two ways tools plug into it:

- ``multi_instance_write(...)`` in ``multi.py`` — the standard helper for
  WRITE tools. Takes one ``apply_one(name)`` callable plus the list of target
  instances. Sends one approval card for the whole batch and fans out the
  execution after approval. Almost every WRITE tool uses this.
- ``submit_for_approval(execute=...)`` — the lower-level primitive that
  ``multi_instance_write`` is built on. Direct callers (the few tools in
  ``users.py`` and ``service_accounts.py``) use it when they need their own
  per-instance lookup logic before the fan-out.

Approval mode — ``SUMO_MCP_APPROVAL_MODE``, parsed ONCE in
``server.create_server()`` via ``configure_mode_from_env()``:

- ``enforce`` (default): every WRITE goes through its gate — the soft tier's
  confirm_token round-trip or the Teams card. There is no per-tool bypass
  and no environment switch that disarms a single tier.
- ``auto``: the testing mode. The same pipeline runs — prepared-action
  binding, identity capture and pre-mutation re-verification, pending entry,
  single-use runner claim, signal file — but the decision comes from
  ``_auto_decide`` instead of a human, synchronously on the caller's loop,
  and the action result is returned inline. Every gated response is stamped
  ``approval_mode: "auto"``. Refused at startup unless ``SUMO_MCP_CONFIG_DIR``
  names a non-default registry, so auto mode can only reach tenants that were
  deliberately registered for testing.
- ``auto-all-tenants``: ``auto`` without the registry restriction, for a
  one-off bulk job in a dedicated shell. Never put it in a config file.

Any other value refuses to start — a typo must not silently pick a setting.
"""

from __future__ import annotations

import asyncio
import functools
import glob
import hashlib
import inspect
import json as _json
import logging
import os
import secrets
import shlex
import socket
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Coroutine

import httpx

from .config import CONFIG_DIR, DEFAULT_CONFIG_DIR, state_paths
from .util import ensure_private_dir, fanout_argument_problem, format_response
from .actions import ActionRunner, PreparedAction, redact, sanitize_error

logger = logging.getLogger(__name__)

# Shared tracking for pending approval requests across all tool modules.
# Keys are correlation_id strings, values are dicts with at minimum:
#   task, approval_result, action_result, error
pending_approvals: dict[str, dict[str, Any]] = {}
# Approval workflows run as tasks on the server's event loop, the same model
# as background searches: the decision comes from the 202-and-poll status
# endpoint (short requests, no long-held connection), so nothing needs a
# private loop. ``_workers`` tracks the live tasks so shutdown can abandon
# them; ``_stopping`` refuses new submissions and executions once shutdown
# has begun.
_workers: set[asyncio.Task] = set()
_stopping = False

# TCP keepalive socket options — detect silently dropped connections.
_KEEPALIVE_OPTIONS = [
    (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
]
# macOS-specific keepalive tuning (idle=30s, interval=10s) — these attrs
# don't exist on Windows; getattr keeps the static checker quiet.
if hasattr(socket, "TCP_KEEPIDLE"):
    _KEEPALIVE_OPTIONS.append((socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPIDLE"), 30))
if hasattr(socket, "TCP_KEEPINTVL"):
    _KEEPALIVE_OPTIONS.append((socket.IPPROTO_TCP, getattr(socket, "TCP_KEEPINTVL"), 10))


def run_in_background(coro: Coroutine) -> asyncio.Task:
    """Schedule an approval workflow as a task on the running event loop.

    The task inherits the caller's context — the prepared invocation
    travels with it — and shares the loop's HTTP clients and per-tenant
    pacing. It is tracked in ``_workers`` until it finishes;
    ``shutdown_approvals`` cancels whatever is still pending.
    """

    async def _owned() -> None:
        task = asyncio.current_task()
        assert task is not None
        _workers.add(task)
        try:
            # The workflow checks _stopping inside its try/finally so even
            # a worker first scheduled during shutdown publishes abandonment.
            await coro
        finally:
            _workers.discard(task)

    task = asyncio.create_task(_owned(), name="approval")

    def _report(done: asyncio.Task) -> None:
        if done.cancelled():
            return
        exc = done.exception()
        if exc is not None:
            logger.error("Background approval task failed: %s", sanitize_error(exc))

    task.add_done_callback(_report)
    return task


async def shutdown_approvals() -> None:
    """Abandon this process's pending approvals; never replay them on restart."""
    global _stopping
    _stopping = True
    # Let same-tick workers enter the workflow's cancellation handler, with
    # executions already disabled. A ready decision must not race shutdown.
    await asyncio.sleep(0)
    workers = [task for task in list(_workers) if not task.done()]
    for task in workers:
        task.cancel()
    if workers:
        await asyncio.gather(*workers, return_exceptions=True)


def start_approvals() -> None:
    global _stopping
    _stopping = False


APPROVAL_MODE_ENV = "SUMO_MCP_APPROVAL_MODE"
_MODE_VALUES = ("enforce", "auto", "auto-all-tenants")


@dataclass(frozen=True)
class ApprovalMode:
    """Decision source for the WRITE gates.

    ``auto`` means every gate auto-approves (testing mode); ``source`` names
    the setting that put the server there, for log lines and responses.
    """
    auto: bool
    source: str

    @property
    def name(self) -> str:
        return "auto" if self.auto else "enforce"

    @classmethod
    def enforce(cls) -> "ApprovalMode":
        return cls(False, "enforce")

    @classmethod
    def auto_mode(cls, value: str = "auto") -> "ApprovalMode":
        return cls(True, f"{APPROVAL_MODE_ENV}={value}")


# Published by configure_mode_from_env() at server construction. Module code
# reads this global at call time; tests monkeypatch it directly.
mode: ApprovalMode = ApprovalMode.enforce()


def configure_mode_from_env() -> ApprovalMode:
    """Parse ``SUMO_MCP_APPROVAL_MODE`` once and publish it as ``mode``.

    Unknown values refuse to start: a typo must not silently land on either
    setting. ``auto`` additionally refuses the default config dir — the
    registry that holds the production tenants — so a stray export can never
    auto-approve against them; ``auto-all-tenants`` is the explicit escape
    hatch for a one-off bulk job in a dedicated shell.
    """
    global mode
    raw = os.environ.get(APPROVAL_MODE_ENV, "").strip().lower() or "enforce"
    if raw not in _MODE_VALUES:
        raise ValueError(
            f"{APPROVAL_MODE_ENV}={raw!r} is not one of {list(_MODE_VALUES)}. "
            f"Refusing to start rather than guess which gates are armed."
        )
    if raw == "auto" and CONFIG_DIR.resolve() == DEFAULT_CONFIG_DIR.resolve():
        raise ValueError(
            f"{APPROVAL_MODE_ENV}=auto refuses to run against the default "
            f"registry ({DEFAULT_CONFIG_DIR}). Point SUMO_MCP_CONFIG_DIR at a "
            f"registry that holds only test tenants, or set "
            f"{APPROVAL_MODE_ENV}=auto-all-tenants for a one-off job."
        )
    mode = ApprovalMode.enforce() if raw == "enforce" else ApprovalMode.auto_mode(raw)
    return mode


# --- Soft-tier confirmation tokens -------------------------------------
# check_confirmation() is the server-side gate that @confirm_with_user wraps
# every soft-tier tool with. Tokens are single-use, expire after
# _CONFIRM_TTL_SECONDS, and are bound to the exact (tool_name, arguments)
# pair they were issued for — a confirmed call whose arguments drifted must
# re-confirm, never execute. In auto mode (SUMO_MCP_APPROVAL_MODE=auto) the
# gate auto-approves: the fingerprint and prepared action are still built,
# the call just proceeds without the round-trip.

_CONFIRM_TTL_SECONDS = 600
_pending_confirmations: dict[str, dict[str, Any]] = {}

# Appended to every @confirm_with_user tool docstring so the injected
# parameter is documented where LLM callers actually read it.
_CONFIRM_TOKEN_DOC = """

        confirm_token: Confirmation token from this tool's
            confirmation_required response. Omit on the first call."""


def _confirmation_fingerprint(
    tool_name: str,
    parameters: dict[str, Any],
    preview: dict[str, Any] | None = None,
) -> str:
    canonical = _json.dumps(
        {
            "tool": tool_name,
            "parameters": parameters,
            "identity_preview": preview,
        },
        sort_keys=True, default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def check_confirmation(
    *,
    tool_name: str,
    description: str,
    parameters: dict[str, Any],
    confirm_token: str,
    preview: dict[str, Any] | None = None,
    action: PreparedAction | None = None,
) -> str | None:
    """Enforced two-phase confirmation gate for soft-tier WRITE tools.

    ``preview`` (optional) is derived, per-target context shown alongside
    the parameters in phase one — e.g. what a per-instance ID names on each
    fan-out target. It is part of the token binding, so identity drift after
    phase one invalidates the confirmation.

    Returns None when execution may proceed. Otherwise returns the JSON
    envelope the tool must return INSTEAD of executing:

    - Without ``confirm_token``: a ``confirmation_required`` response
      carrying a fresh single-use token, the action description, and the
      arguments the token is bound to (credential-shaped values redacted in
      the echo, but still part of the binding).
    - With an unknown/expired/reused token, or a token issued for a
      different tool or different arguments: an error response telling the
      caller to re-confirm. The token is consumed either way (single-use).
    """
    if mode.auto:
        logger.warning(
            "%s — auto-approving confirmation for %s", mode.source, tool_name,
        )
        return None

    now = time.time()
    for stale in [
        tok for tok, entry in _pending_confirmations.items()
        if now - entry["created_at"] > _CONFIRM_TTL_SECONDS
    ]:
        del _pending_confirmations[stale]

    fingerprint = _confirmation_fingerprint(tool_name, parameters, preview)
    if action is not None:
        fingerprint = hashlib.sha256((fingerprint + action.fingerprint).encode()).hexdigest()
    if not confirm_token:
        token = secrets.token_hex(16)
        _pending_confirmations[token] = {
            "tool_name": tool_name,
            "fingerprint": fingerprint,
            "created_at": now,
        }
        display = redact(parameters)
        logger.info(
            "Confirmation required for %s — token issued (not executed)",
            tool_name,
        )
        return format_response(
            status="confirmation_required",
            message=(
                f"CONFIRMATION REQUIRED — {tool_name} was NOT executed. Show "
                f"the user exactly what this call will do, get their "
                f"explicit go-ahead, then repeat the call with the SAME "
                f"arguments plus confirm_token={token!r}. The token is "
                f"single-use and expires in {_CONFIRM_TTL_SECONDS // 60} "
                f"minutes."
            ),
            data={
                "action": description,
                "parameters": display,
                **({"identity_preview": preview} if preview else {}),
                **({"target_bindings": action.invocation.target_preview()} if action else {}),
                "confirm_token": token,
                "expires_in_seconds": _CONFIRM_TTL_SECONDS,
                "approval_mode": mode.name,
            },
        )

    entry = _pending_confirmations.pop(confirm_token, None)  # single-use
    if entry is None:
        return format_response(
            status="error",
            message=(
                f"confirm_token is unknown, already used, or expired (tokens "
                f"are single-use and live {_CONFIRM_TTL_SECONDS // 60} "
                f"minutes). Nothing was executed — call {tool_name} again "
                f"without confirm_token for a fresh confirmation prompt."
            ),
        )
    if entry["tool_name"] != tool_name or entry["fingerprint"] != fingerprint:
        logger.error(
            "confirm_token for %s presented with drifted tool/arguments — refusing",
            tool_name,
        )
        return format_response(
            status="error",
            message=(
                f"confirm_token was issued for a different call than this "
                f"{tool_name} invocation (the tool or its arguments differ). "
                f"The user's confirmation covers exactly what was shown when "
                f"the token was issued — nothing was executed. Call again "
                f"without confirm_token to get a fresh prompt for the new "
                f"arguments."
            ),
        )
    logger.info("Confirmation token accepted for %s — executing", tool_name)
    return None


def _stamp_mode(result: Any) -> Any:
    """Add ``approval_mode`` to a JSON-envelope tool result.

    Used in auto mode so a transcript shows that a soft-tier write ran with
    no confirmation round-trip. Non-JSON results pass through untouched.
    """
    if not isinstance(result, str):
        return result
    try:
        parsed = _json.loads(result)
    except ValueError:
        return result
    if not isinstance(parsed, dict):
        return result
    parsed["approval_mode"] = mode.name
    return _json.dumps(parsed, indent=2, default=str)


def confirm_with_user(fn):
    """Soft-tier WRITE gate: enforced two-step acknowledgement (decorator).

    Historically a bare marker (``fn._confirm_with_user = True``) that
    trusted the calling LLM to ask the user first — 2026-08-28 review port
    from qualys-mcp: advisory-only meant a direct client or a
    prompt-injected agent could run soft-tier writes with no confirmation
    at all. The decorator now WRAPS the tool: it appends a ``confirm_token``
    keyword parameter to the exposed signature, and a call without the
    token executes nothing — it returns ``status: "confirmation_required"``
    plus a single-use token bound to the exact tool + arguments (see
    ``check_confirmation``). Repeating the call with the token executes.
    This prevents accidental one-call execution but is NOT authenticated
    proof of human approval — the same client receives and can resubmit the
    token; ops needing a real human gate belong on the Teams-approval tier.

    Stack order is ``@tool_safe`` / ``@confirm_with_user`` /
    ``@multi_instance`` (where present) / ``@write_tool`` — the gate sits
    OUTSIDE the fan-out, so one confirmation covers the whole batch and the
    ``instances`` argument is part of what the token binds.

    The three tiers:
    - no decorator           — agent may invoke autonomously (READ tools)
    - ``@confirm_with_user`` — soft tier; enforced confirm_token round-trip
    - ``multi_instance_write`` — hard tier; Teams approval card

    In auto mode (``SUMO_MCP_APPROVAL_MODE=auto``) the round-trip is skipped
    and the tool's result is stamped ``approval_mode: "auto"``.
    """
    sig = inspect.signature(fn)

    @functools.wraps(fn)
    async def wrapper(*args, confirm_token: str = "", **kwargs):
        # A fan-out that @multi_instance will refuse must be refused HERE too,
        # so the caller learns about it before (not after) confirming — and a
        # per-instance ID is resolved on every target so the confirmation
        # shows what it names everywhere (identity_preview).
        preview: dict[str, Any] | None = None
        if kwargs.get("instances"):
            problem = fanout_argument_problem(fn, kwargs)
            if problem:
                return format_response(status="error", message=problem)
            if getattr(fn, "_identity_guards", ()) and not mode.auto:
                from .multi import _resolve_instances, enforce_identity_guards  # lazy: multi imports approval
                try:
                    preview = await enforce_identity_guards(
                        fn, kwargs, _resolve_instances(kwargs["instances"]),
                    )
                except ValueError as e:
                    return format_response(status="error", message=str(e))
        try:
            parameters = dict(sig.bind_partial(*args, **kwargs).arguments)
        except TypeError:
            # A positional call the exposed (keyword-only) signature cannot
            # bind — fingerprint the raw call shape instead. Both phases of
            # a confirmation must simply call the same way.
            parameters = {"__args__": [str(a) for a in args], **kwargs}
        action = PreparedAction.prepare(
            fn.__name__, {"arguments": parameters, "identity_preview": preview},
            policy="confirmation", ttl=_CONFIRM_TTL_SECONDS,
        )
        gate = check_confirmation(
            tool_name=fn.__name__,
            description=(
                f"Execute WRITE tool {fn.__name__} with the parameters shown."
            ),
            parameters=parameters,
            confirm_token=confirm_token,
            preview=preview,
            action=action,
        )
        if gate is not None:
            return gate
        async def execute():
            if preview is not None:
                return await fn(*args, _approved_identity_preview=preview, **kwargs)
            return await fn(*args, **kwargs)
        result = await ActionRunner(action).run(execute)
        return _stamp_mode(result) if mode.auto else result

    params = list(sig.parameters.values())
    params.append(inspect.Parameter(
        "confirm_token", inspect.Parameter.KEYWORD_ONLY,
        default="", annotation=str,
    ))
    # FastMCP introspects __signature__ (same idiom as @multi_instance);
    # setattr keeps the static checker quiet.
    setattr(wrapper, "__signature__", sig.replace(parameters=params))
    wrapper.__doc__ = (fn.__doc__ or "") + _CONFIRM_TOKEN_DOC
    setattr(wrapper, "_confirm_with_user", True)
    setattr(wrapper, "_write_policy", "confirmation")
    return wrapper


# --- Signal files for background notification ---
# When an approval completes, a JSON file is written so that a background
# bash watcher (run via Claude Code's run_in_background) can detect it and
# notify the LLM without polling.

# Signal files can carry sensitive action results (e.g. the secret of a
# freshly minted access key), so they live in a private 0o700 subdirectory
# of the configured state root and are written 0o600. Configured servers
# and tests therefore have independent retention namespaces.
_SIGNAL_DIR = str(state_paths.signals)


def _signal_file_path(correlation_id: str) -> str:
    return os.path.join(_SIGNAL_DIR, f"sumo_approval_{correlation_id}.json")


def _write_signal_file(correlation_id: str) -> None:
    """Write final approval state to a signal file for background watchers."""
    entry = pending_approvals.get(correlation_id, {})
    approval = entry.get("approval_result")
    action = entry.get("action_result")

    signal = {
        "correlation_id": correlation_id,
        "tool_name": entry.get("tool_name", "unknown"),
        "approved": bool(
            isinstance(approval, dict)
            and _decision_is_approved(approval, correlation_id)
        ),
        "decision": approval.get("decision", "unknown") if approval else "error",
        "action_result": action,
        "error": entry.get("error"),
    }

    path = _signal_file_path(correlation_id)
    try:
        # Creation + safety checks (0o700, symlink/ownership rejection)
        # live in util.ensure_private_dir — shared with cache.py mirrors.
        ensure_private_dir(_SIGNAL_DIR)
        # 0o600 before any data lands; tmp + atomic replace so the bash
        # watcher (`[ -f path ] && cat path`) never reads a half-written file.
        tmp = path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            _json.dump(signal, f, indent=2, default=str)
        os.replace(tmp, path)
        logger.info("Signal file written: %s", path)
    except Exception:
        logger.exception("Failed to write signal file: %s", path)


def watch_command(correlation_id: str) -> str:
    """Return a bash command that blocks until the approval signal file appears."""
    path = shlex.quote(_signal_file_path(correlation_id))
    return f"while [ ! -f {path} ]; do sleep 3; done && cat {path}"


_SIGNAL_MAX_AGE_SECONDS = 7 * 86400  # 7 days


def sweep_stale_signals(max_age_seconds: int = _SIGNAL_MAX_AGE_SECONDS) -> int:
    """Remove sumo_approval_*.json files older than max_age_seconds. Returns count removed.

    Called at server startup. Age-based rather than delete-on-read because the
    bash watcher from a prior session may still be reading the file across a
    server restart.
    """
    now = time.time()
    # `*.json*` also catches orphaned `.json.tmp` files from a crash between
    # the tmp write and the atomic replace.
    pattern = os.path.join(_SIGNAL_DIR, "sumo_approval_*.json*")
    removed = 0
    for path in glob.glob(pattern):
        try:
            if now - os.path.getmtime(path) > max_age_seconds:
                os.unlink(path)
                removed += 1
        except OSError:
            pass
    return removed


# Approval workflow URL — check env var first, then config file.
_CONFIG_FILE = str(CONFIG_DIR / "approval.json")


def _get_workflow_url() -> str:
    url = os.environ.get("MCP_APPROVAL_WORKFLOW_URL", "")
    if url:
        return url
    # Fall back to config file
    try:
        import json
        with open(_CONFIG_FILE) as f:
            data = json.load(f)
        return data.get("workflow_url", "")
    except (FileNotFoundError, ValueError):
        return ""


def _get_channel_url() -> str:
    url = os.environ.get("MCP_APPROVAL_TEAMS_CHANNEL_URL", "")
    if url:
        return url
    try:
        import json
        with open(_CONFIG_FILE) as f:
            data = json.load(f)
        return data.get("channel_url", "")
    except (FileNotFoundError, ValueError):
        return ""


def _get_status_url() -> str:
    """URL of the mcp-approval-status workflow the client polls for the decision.

    The approval workflow no longer holds the HTTP connection open until the
    human responds — Azure's front end caps an inbound request at ~230s, so a
    human-paced approval could never be delivered synchronously. Instead the
    trigger returns 202 immediately and the decision is written to a blob; this
    status endpoint (keyed by correlation_id) reports it back: 200 + decision
    once resolved, 202 while pending.
    """
    url = os.environ.get("MCP_APPROVAL_STATUS_URL", "")
    if url:
        return url
    try:
        import json
        with open(_CONFIG_FILE) as f:
            data = json.load(f)
        return data.get("status_url", "")
    except (FileNotFoundError, ValueError):
        return ""

# Default timeout: 30 minutes to poll for the human's decision.
try:
    DEFAULT_TIMEOUT_SECONDS = int(os.environ.get("MCP_APPROVAL_TIMEOUT", "1800"))
except ValueError:
    logger.warning("Invalid MCP_APPROVAL_TIMEOUT value, using 1800")
    DEFAULT_TIMEOUT_SECONDS = 1800

# How often the client polls the status endpoint for the decision.
try:
    DEFAULT_POLL_INTERVAL_SECONDS = int(os.environ.get("MCP_APPROVAL_POLL_INTERVAL", "5"))
except ValueError:
    logger.warning("Invalid MCP_APPROVAL_POLL_INTERVAL value, using 5")
    DEFAULT_POLL_INTERVAL_SECONDS = 5


async def require_approval(
    mcp_server: str,
    tool_name: str,
    description: str,
    group_id: str | None = None,
    channel_id: str | None = None,
    channel_url: str | None = None,
    parameters: dict[str, Any] | None = None,
    risk_level: str = "medium",
    requested_by: str = "mcp-server",
    correlation_id: str | None = None,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    workflow_url: str | None = None,
    status_url: str | None = None,
    poll_interval: int = DEFAULT_POLL_INTERVAL_SECONDS,
) -> dict[str, Any]:
    """
    Trigger the approval workflow and poll for the human decision.

    The workflow accepts the request (HTTP 202) immediately, posts a Teams
    card with Action.Submit buttons, and — only on an authenticated human
    click — writes the decision to a blob. We then poll the status endpoint
    (keyed by correlation_id) until it reports a terminal decision. This
    replaces the old hold-the-connection-open model, which could not survive
    Azure's ~230s inbound-request cap for human-paced approvals.

    Returns a dict with at minimum:
        {
            "approved": bool,
            "decision": "approve" | "decline" | "timeout",
            "correlation_id": str,
            "responder": str | None,
            "responded_at": str | None,
        }

    Raises:
        ValueError: if no workflow URL or status URL is configured
        RuntimeError: if the workflow trigger returns an error (URL omitted)
    """
    url = workflow_url or _get_workflow_url()
    if not url:
        raise ValueError(
            "No approval workflow URL configured. "
            "Set MCP_APPROVAL_WORKFLOW_URL env var or pass workflow_url parameter."
        )
    poll_url = status_url or _get_status_url()
    if not poll_url:
        raise ValueError(
            "No approval status URL configured. "
            "Set MCP_APPROVAL_STATUS_URL env var or add status_url to approval.json."
        )
    if not channel_url and not (group_id and channel_id):
        raise ValueError(
            "Provide either channel_url or both group_id and channel_id."
        )

    cid = correlation_id or str(uuid.uuid4())

    payload: dict[str, Any] = {
        "mcp_server": mcp_server,
        "tool_name": tool_name,
        "description": description,
        "parameters": parameters or {},
        "risk_level": risk_level,
        "requested_by": requested_by,
        "correlation_id": cid,
    }
    if channel_url:
        payload["channel_url"] = channel_url
    if group_id:
        payload["group_id"] = group_id
    if channel_id:
        payload["channel_id"] = channel_id

    sep = "&" if "?" in poll_url else "?"
    poll_url = f"{poll_url}{sep}correlation_id={cid}"

    transport = httpx.AsyncHTTPTransport(
        socket_options=_KEEPALIVE_OPTIONS,
    )
    async with httpx.AsyncClient(transport=transport) as client:
        logger.info("Triggering approval workflow: tool=%s, cid=%s", tool_name, cid)
        response = await client.post(
            url,
            json=payload,
            timeout=httpx.Timeout(60.0, connect=30.0),
        )
        if response.status_code >= 400:
            raise RuntimeError(f"Approval workflow trigger returned HTTP {response.status_code}.")
        logger.info("Approval request accepted (cid=%s); polling for decision", cid)

        # Poll the status endpoint until a terminal decision or timeout. Give
        # the poll loop a small buffer past the workflow's own wait so we
        # prefer the authoritative timeout decision the workflow writes.
        deadline = time.monotonic() + timeout + 60
        while True:
            try:
                s = await client.get(poll_url, timeout=httpx.Timeout(30.0, connect=30.0))
            except httpx.HTTPError as e:
                logger.warning("Status poll error (cid=%s): %s", cid, sanitize_error(e))
                s = None

            if s is not None and s.status_code == 200:
                result = s.json()
                result_cid = result.get("correlation_id")
                if result_cid is not None and str(result_cid) != cid:
                    # A decision payload for a different card must never
                    # terminate this poll (2026-08-27 review finding).
                    logger.warning(
                        "Status poll returned foreign correlation_id %s "
                        "(want %s) — ignoring payload", result_cid, cid,
                    )
                elif result.get("decision") in ("approve", "decline", "timeout"):
                    logger.info(
                        "Approval decision received: cid=%s, decision=%s, responder=%s",
                        cid, result.get("decision"), result.get("responder"),
                    )
                    return result

            if time.monotonic() >= deadline:
                logger.warning("Approval polling timed out (cid=%s)", cid)
                return {
                    "approved": False,
                    "decision": "timeout",
                    "correlation_id": cid,
                    "responder": None,
                    "responded_at": None,
                }

            await asyncio.sleep(poll_interval)


def _decision_is_approved(result: dict[str, Any], correlation_id: str) -> bool:
    """True only for an internally consistent approve decision.

    The workflow's status payload carries both ``decision`` and ``approved``;
    execution requires decision == "approve" AND approved is True AND the
    payload's correlation_id to be present and match this card's (verified
    2026-08-27: both terminal blob writers in the shared mcp-approval Logic
    App stamp correlation_id, so a missing echo means a foreign or malformed
    payload). A
    contradictory payload — e.g. ``{"decision": "decline", "approved": true}``
    — is treated as NOT approved and logged loudly, never executed
    (2026-08-27 review finding, found on the qualys-mcp sibling and ported
    here: execution previously keyed on ``approved`` alone while polling
    keyed on ``decision``).
    """
    result_cid = result.get("correlation_id")
    if result_cid is None or str(result_cid) != correlation_id:
        logger.error(
            "Approval payload correlation_id %s is missing or does not match card %s "
            "— refusing to execute",
            result_cid, correlation_id,
        )
        return False
    decision = result.get("decision")
    approved = result.get("approved")
    if decision == "approve" and approved is True:
        return True
    if decision == "approve" or approved:
        logger.error(
            "Contradictory approval payload (cid=%s): decision=%r, approved=%r "
            "— treating as NOT approved",
            correlation_id, decision, approved,
        )
    return False


async def _auto_decide(*, correlation_id: str, **_: Any) -> dict[str, Any]:
    """Stand-in for ``require_approval`` in auto mode: approve immediately.

    Returns the same payload shape the status endpoint produces, so
    ``_decision_is_approved`` and the signal file see an ordinary decision.
    """
    return {
        "approved": True,
        "decision": "approve",
        "correlation_id": correlation_id,
        "responder": f"auto ({mode.source})",
        "responded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


async def submit_for_approval(
    *,
    tool_name: str,
    description: str,
    parameters: dict[str, Any],
    execute: Callable[[], Coroutine[Any, Any, dict[str, Any]]],
    risk_level: str = "high",
    entry_extras: dict[str, Any] | None = None,
    response_extras: dict[str, Any] | None = None,
    response_message: str | None = None,
    target_names: list[str] | None = None,
) -> str:
    """Submit a tool action for human approval via Teams.

    Enforce mode: creates a correlation ID, sends the approval request from
    a background task on the server's event loop, and returns immediately.
    If approved, *execute* is called and its return value stored as the
    ``action_result``.

    Auto mode (``SUMO_MCP_APPROVAL_MODE=auto``): the same pipeline runs on
    the caller's loop with ``_auto_decide`` standing in for the Teams
    decision — pending entry, prepared-action claim, the identity re-checks
    inside *execute*, signal file — and the action result is returned
    inline. The response is stamped ``approval_mode: "auto"`` and carries no
    ``watch_command`` (there is nothing left to wait for).

    Args:
        tool_name: Name of the tool requesting approval.
        description: Human-readable description for the approval card.
        parameters: Dict shown on the approval card.
        execute: Async callable that performs the actual operation.
            Must return a dict with at least ``status`` and ``message``.
        risk_level: Risk level for the approval card.
        entry_extras: Extra fields merged into the pending_approvals entry.
        response_extras: Extra fields merged into the response data.
        response_message: Custom message for the immediate response.
        target_names: Resolved targets for adapters without a tool invocation.
    """
    from .util import format_response as _fmt

    if _stopping:
        raise RuntimeError("Server is stopping; approval was not submitted.")
    action = PreparedAction.prepare(
        tool_name, parameters, policy="approval",
        ttl=max(1, DEFAULT_TIMEOUT_SECONDS) + 120, target_names=target_names,
    )
    parameters = action.parameters()
    runner = ActionRunner(action)

    # Prune stale entries so the dict doesn't grow for the server's lifetime.
    # Completed entries stay for a day so check_approval_status can see them.
    cutoff = time.time() - 86400
    for cid in [c for c, e in pending_approvals.items() if e.get("created_at", 0) < cutoff]:
        del pending_approvals[cid]

    correlation_id = str(uuid.uuid4())
    entry: dict[str, Any] = {
        "tool_name": tool_name,
        "parameters": parameters,
        "created_at": time.time(),
        "approval_result": None,
        "action_result": None,
        "error": None,
        "action_fingerprint": action.fingerprint,
        "state": "pending",
        "approval_mode": mode.name,
    }
    if entry_extras:
        entry.update(entry_extras)
    pending_approvals[correlation_id] = entry

    async def _decide_and_execute(
        decide: Callable[..., Coroutine[Any, Any, dict[str, Any]]],
    ) -> None:
        """Obtain a decision from ``decide`` and run the action on approval.

        Shared by both modes: enforce runs it as a background task with
        ``require_approval``; auto awaits it inline with ``_auto_decide``.
        """
        try:
            if _stopping:
                raise asyncio.CancelledError
            result = await decide(
                mcp_server="sumologic",
                tool_name=tool_name,
                description=description,
                parameters=parameters,
                risk_level=risk_level,
                requested_by="claude-code",
                correlation_id=correlation_id,
                channel_url=_get_channel_url(),
            )
            entry["approval_result"] = result

            if _decision_is_approved(result, correlation_id):
                if _stopping:
                    raise asyncio.CancelledError
                logger.info("Approval granted for %s (cid=%s), executing", tool_name, correlation_id)
                entry["state"] = "executing"
                action_result = await runner.run(execute)
                entry["action_result"] = action_result
                entry["state"] = "completed"
                logger.info("%s executed (cid=%s)", tool_name, correlation_id)
            else:
                decision = result.get("decision", "unknown")
                if decision == "approve" or result.get("approved"):
                    # _decision_is_approved refused a contradictory payload.
                    entry["action_result"] = {
                        "status": "skipped",
                        "message": (
                            "Action NOT executed — the approval status payload was "
                            "internally inconsistent (decision/approved/correlation_id "
                            "disagree). Check the approval workflow before re-running."
                        ),
                    }
                else:
                    entry["action_result"] = {
                        "status": "skipped",
                        "message": f"Action not executed — approval {decision}.",
                    }
                logger.info("Approval not granted for %s (cid=%s): %s", tool_name, correlation_id, decision)
                entry["state"] = "completed"
        except asyncio.CancelledError:
            entry["error"] = (
                f"Server stopped while action was {entry['state']}; action abandoned. "
                "Execution may be partial if it had started. Verify actual state before retrying."
            )
            entry["state"] = "abandoned"
            raise
        except Exception as e:
            logger.error("%s approval/execute failed (cid=%s): %s", tool_name, correlation_id, sanitize_error(e))
            entry["error"] = sanitize_error(e)
            entry["state"] = "failed"
        finally:
            _write_signal_file(correlation_id)

    resp_data: dict[str, Any] = {
        "correlation_id": correlation_id,
        "tool_name": tool_name,
        "approval_mode": mode.name,
    }
    if response_extras:
        resp_data.update(response_extras)

    if mode.auto:
        logger.warning("%s — auto-approving %s (cid=%s)", mode.source, tool_name, correlation_id)
        await _decide_and_execute(_auto_decide)
        if entry.get("error"):
            return _fmt(
                status="error",
                message=(
                    f"{tool_name} was auto-approved ({mode.source}) but execution "
                    f"failed: {entry['error']}"
                ),
                data=resp_data,
            )
        resp_data["action_result"] = entry["action_result"]
        return _fmt(
            data=resp_data,
            message=f"Auto-approved ({mode.source}): {tool_name} executed directly.",
        )

    run_in_background(_decide_and_execute(require_approval))
    resp_data["watch_command"] = watch_command(correlation_id)

    msg = response_message or (
        f"Approval request sent to Teams for {tool_name}. "
        f"Run the watch_command with run_in_background to be "
        f"notified when the approval completes."
    )
    return _fmt(data=resp_data, message=msg)


def require_approval_sync(
    mcp_server: str,
    tool_name: str,
    description: str,
    **kwargs: Any,
) -> dict[str, Any]:
    """Synchronous wrapper around require_approval (CLI/script use only).

    Uses asyncio.run(), so this must NOT be called from within an existing
    event loop. For async contexts, await require_approval() directly.
    """
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        loop = None
    if loop is not None:
        raise RuntimeError(
            "require_approval_sync cannot be called from an async context. "
            "Use 'await require_approval(...)' instead."
        )
    return asyncio.run(
        require_approval(
            mcp_server=mcp_server,
            tool_name=tool_name,
            description=description,
            **kwargs,
        )
    )


if __name__ == "__main__":
    # Quick smoke test
    import json
    import sys

    if not _get_workflow_url():
        print("Set MCP_APPROVAL_WORKFLOW_URL to test.")
        sys.exit(1)

    result = require_approval_sync(
        mcp_server="test",
        tool_name="test_action",
        description="This is a test approval request from the MCP approval client.",
        parameters={"example_param": "example_value"},
        risk_level="low",
        requested_by="manual-test",
    )
    print(json.dumps(result, indent=2))
