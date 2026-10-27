"""Background search job management for asynchronous searches.

``start_search`` returns a handle immediately; per-instance search jobs run
as asyncio tasks on the server's event loop, which lives for the server's
lifetime — tasks keep running between tool calls. Results land in the
response cache (retrieve with ``query_cached``) or inline on the handle for
small result sets.

A status file per handle (``~/.sumologic-mcp/jobs/<search_id>.json``)
mirrors the in-memory state so external watchers (Claude Code background
Bash / Monitor) get push semantics: the file's ``overall`` field flips from
"running" to "done" when every per-instance sub-job reaches a terminal
state. The startup sweep rewrites files left "running" only after acquiring
their owner's OS lock, proving the process exited. Legacy files without
ownership evidence are left untouched.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import hashlib
import logging
import os
import shlex
import time
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone as dt_timezone
from pathlib import Path
from typing import Any

from .cache import cache, exceeds_inline_budget, MAX_LIVE_TTL
from .client import run_search_job, request
from .config import Instance, TargetSnapshot, registry, state_paths
from .util import env_int, parse_time, safe_id
from .actions import Invocation, bind_invocation
from .ownership import ProcessOwner, claim_abandoned

logger = logging.getLogger(__name__)

JOBS_DIR = state_paths.jobs


def _binding(instance: Instance) -> str:
    """Stable across restarts, without persisting credentials in status files."""
    return hashlib.sha256(json.dumps([instance.base_url, instance.access_id, instance.access_key]).encode()).hexdigest()

# Sub-job states that will never change again.
TERMINAL_STATES = frozenset({"complete", "partial", "failed", "cancelled", "lost"})

# Async results wait in the cache longer than the default 10 min because
# collection is deferred by design — the agent may come back much later.
# This is the longest TTL in the server; cache.MAX_LIVE_TTL (which the
# mirror sweep honours) is defined as exactly this.
ASYNC_RESULT_TTL = MAX_LIVE_TTL

# How long a finished handle stays queryable before being reaped.
HANDLE_RETENTION_SECONDS = 3600

# Status files older than this are deleted by the startup sweep.
FILE_MAX_AGE_SECONDS = 86400

# Periodic status-file flush interval while a search is running.
STATUS_FLUSH_INTERVAL = 5.0

# Cap on concurrently RUNNING background sub-jobs — Sumo caps concurrent
# search jobs per org. Sub-jobs beyond the cap queue (state "queued").
_MAX_CONCURRENT = max(1, env_int("SUMO_MAX_BACKGROUND_SEARCHES", 10))


@dataclass
class SubJob:
    """One instance's search within a (possibly multi-instance) handle."""
    instance: str
    state: str = "queued"  # queued|running|complete|partial|failed|cancelled|lost
    progress: dict[str, Any] = field(default_factory=dict)  # live-updated by run_search_job
    result_summary: dict[str, Any] | None = None
    cache_id: str | None = None
    profile: dict[str, Any] | None = None
    results_inline: list[dict[str, Any]] | None = None
    error: str | None = None
    task: asyncio.Task | None = None
    target: TargetSnapshot | None = field(default=None, repr=False)


@dataclass
class SearchHandle:
    search_id: str
    query: str
    from_time: str
    to_time: str
    created_at: float
    subjobs: dict[str, SubJob]
    finished_at: float | None = None
    flusher: asyncio.Task | None = None
    timezone: str = "UTC"

    @property
    def overall(self) -> str:
        done = all(s.state in TERMINAL_STATES for s in self.subjobs.values())
        return "done" if done else "running"


def _never_started(task: asyncio.Task) -> bool:
    """True if the loop has not yet entered the task's coroutine."""
    coro = task.get_coro()
    return inspect.iscoroutine(coro) and inspect.getcoroutinestate(coro) == inspect.CORO_CREATED


class SearchJobManager:
    """Owns background search tasks and their status files."""

    def __init__(self, jobs_dir: Path | None = None, max_concurrent: int = _MAX_CONCURRENT):
        self._handles: dict[str, SearchHandle] = {}
        self._sem = asyncio.Semaphore(max_concurrent)
        self._jobs_dir = jobs_dir if jobs_dir is not None else JOBS_DIR
        self._orphaned_jobs: list[tuple[str, str, str]] = []  # (instance, sumo_job_id, binding)
        self._cleanup_tasks: set[asyncio.Task] = set()
        self._owner: ProcessOwner | None = None

    # ── Public API ──

    def start(
        self,
        instance_names: list[str],
        query: str,
        from_time: str,
        to_time: str,
        timezone: str = "UTC",
        max_results: int = 500,
        timeout_seconds: int = 1800,
    ) -> SearchHandle:
        """Spawn background search tasks and return the handle immediately."""
        targets = {name: registry.snapshot(name) for name in dict.fromkeys(instance_names)}
        anchor = datetime.now(dt_timezone.utc)
        from_time = parse_time(from_time, timezone, anchor=anchor)
        to_time = parse_time(to_time, timezone, anchor=anchor)
        if self._owner is None:
            self._owner = ProcessOwner(self._jobs_dir / "owners")
        self._reap()
        self._cleanup_orphans()

        search_id = f"sj_{uuid.uuid4().hex[:10]}"
        handle = SearchHandle(
            search_id=search_id,
            query=query,
            from_time=from_time,
            to_time=to_time,
            created_at=time.time(),
            subjobs={},
            timezone=timezone,
        )
        for name, target in targets.items():
            sub = SubJob(instance=name, target=target)
            handle.subjobs[name] = sub
            sub.task = asyncio.create_task(
                self._run_one(
                    handle, sub,
                    timezone=timezone,
                    max_results=max_results,
                    timeout_seconds=timeout_seconds,
                ),
                name=f"search:{search_id}:{name}",
            )
        handle.flusher = asyncio.create_task(
            self._flush_periodically(handle), name=f"searchflush:{search_id}"
        )
        self._handles[search_id] = handle
        self._write_status_file(handle)
        logger.info(
            "Background search %s started: %d instance(s), query=%r",
            search_id, len(instance_names), query[:120],
        )
        return handle

    def get(self, search_id: str) -> SearchHandle:
        self._reap()
        handle = self._handles.get(search_id)
        if handle is None:
            raise KeyError(
                f"Unknown search_id '{search_id}'. It may have been reaped "
                f"(handles are kept {HANDLE_RETENTION_SECONDS // 60} min after "
                f"completion) or the server may have restarted since it was "
                f"started. Re-run start_search."
            )
        return handle

    def list(self) -> list[SearchHandle]:
        self._reap()
        return sorted(self._handles.values(), key=lambda h: h.created_at, reverse=True)

    async def wait(self, handles: list[SearchHandle], timeout: float) -> bool:
        """Wait until every sub-job of the given handles settles. True if all done."""
        tasks = [
            s.task for h in handles for s in h.subjobs.values()
            if s.task is not None and not s.task.done()
        ]
        if not tasks:
            return True
        _, pending = await asyncio.wait(tasks, timeout=timeout)
        return not pending

    def cancel(self, search_id: str, instance: str = "") -> list[str]:
        """Cancel in-flight sub-jobs. Returns the instance names cancelled."""
        handle = self.get(search_id)
        if instance:
            if instance not in handle.subjobs:
                raise ValueError(
                    f"Search '{search_id}' has no sub-job for instance "
                    f"'{instance}'. Instances: {', '.join(handle.subjobs)}."
                )
            targets = [handle.subjobs[instance]]
        else:
            targets = list(handle.subjobs.values())

        cancelled = []
        for sub in targets:
            if sub.state in TERMINAL_STATES or sub.task is None or sub.task.done():
                continue
            never_ran = _never_started(sub.task)
            sub.task.cancel()
            cancelled.append(sub.instance)
            if never_ran:
                # Cancelled before the loop ever entered _run_one: its
                # CancelledError handler and finally block will not run, so
                # the sub-job would sit at "queued" and the handle at
                # "running" forever. Record the terminal state here.
                sub.state = "cancelled"
                logger.info(
                    "Background search %s on %s cancelled before it started",
                    handle.search_id, sub.instance,
                )
        if cancelled:
            self._finalize_if_done(handle)
        return cancelled

    def status_path(self, search_id: str) -> Path:
        return self._jobs_dir / f"{search_id}.json"

    def watch_command(self, search_id: str) -> str:
        """Bash command that blocks until the search's status file leaves "running".

        Mirrors the approval workflow's watch_command idiom: run it with the
        Bash tool and run_in_background=true for a single completion
        notification. On restart the sweep settles abandoned owned files.
        """
        path = shlex.quote(str(self.status_path(search_id)))
        return (
            f"while grep -q '\"overall\": \"running\"' {path} 2>/dev/null; "
            f"do sleep 5; done; cat {path}"
        )

    async def shutdown(self) -> None:
        """Cancel every in-flight task and wait for them to settle.

        Called by the server lifespan and tests. A killed process is handled
        by the next startup sweep using the released ownership lock.
        """
        tasks: list[asyncio.Task] = []
        for handle in self._handles.values():
            for sub in handle.subjobs.values():
                if sub.task is not None and not sub.task.done():
                    sub.task.cancel()
                    tasks.append(sub.task)
            if handle.flusher is not None and not handle.flusher.done():
                handle.flusher.cancel()
                tasks.append(handle.flusher)
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self._cleanup_tasks:
            await asyncio.gather(*self._cleanup_tasks, return_exceptions=True)
        if self._owner is not None:
            self._owner.close()
            self._owner = None

    def adopt_orphans(self, orphans: list[tuple[str, str, str]]) -> None:
        """Accept (instance, sumo_job_id, credential binding) from the sweep.

        Deletion is deferred to the first start() call because it needs a
        running event loop and registered instances, neither of which exist
        at module import.
        """
        self._orphaned_jobs.extend(orphans)

    def spill_inline_results(self, handle: SearchHandle, sub: SubJob) -> None:
        """Move a finished sub-job's inline rows into the response cache.

        Each sub-job's rows are measured against the inline budget on their
        own when the job finishes; a fan-out of many just-under-budget
        sub-jobs can still add up to a response several times the cap, so
        the collection tools call this on the largest inline sets until the
        response fits. Idempotent for sub-jobs with no inline rows.
        """
        if sub.results_inline is None:
            return
        rows, sub.results_inline = sub.results_inline, None
        self._cache_rows(sub, rows)
        self._write_status_file(handle)

    # ── Internals ──

    @staticmethod
    def _cache_rows(sub: SubJob, rows: list[dict[str, Any]]) -> None:
        sub.cache_id = cache.store(
            rows,
            source_label=f"async_search_{sub.instance}",
            ttl=ASYNC_RESULT_TTL,
        )
        sub.profile = cache.profile(sub.cache_id)

    async def _run_one(
        self,
        handle: SearchHandle,
        sub: SubJob,
        *,
        timezone: str,
        max_results: int,
        timeout_seconds: int,
    ) -> None:
        try:
            async with self._sem:
                sub.state = "running"
                self._write_status_file(handle)
                assert sub.target is not None
                invocation = Invocation("background_search", "{}", (sub.target,), executing=True)
                with bind_invocation(invocation):
                    invocation.validate()
                    result = await run_search_job(
                        instance_name=sub.instance,
                        query=handle.query,
                        from_time=handle.from_time,
                        to_time=handle.to_time,
                        timezone=timezone,
                        timeout_seconds=timeout_seconds,
                        max_results=max_results,
                        progress=sub.progress,
                    )
            if result.get("status") == "error":
                sub.state = "failed"
                sub.error = result.get("message", "search job failed")
            else:
                sub.state = "partial" if result.get("warning") else "complete"
                results_list = result.pop("results", [])
                sub.result_summary = {
                    k: v for k, v in result.items()
                    if k in (
                        "status", "time_range", "message_count", "record_count",
                        "total_results", "returned_count", "truncated",
                        "elapsed_seconds", "scanned_bytes", "warning",
                    )
                }
                if results_list:
                    if exceeds_inline_budget(results_list):
                        self._cache_rows(sub, results_list)
                    else:
                        sub.results_inline = results_list
            logger.info(
                "Background search %s on %s finished: %s",
                handle.search_id, sub.instance, sub.state,
            )
        except asyncio.CancelledError:
            sub.state = "cancelled"
            logger.info("Background search %s on %s cancelled", handle.search_id, sub.instance)
            raise
        except Exception as e:
            logger.exception("Background search %s failed on %s", handle.search_id, sub.instance)
            sub.state = "failed"
            sub.error = str(e)
        finally:
            self._finalize_if_done(handle)

    async def _flush_periodically(self, handle: SearchHandle) -> None:
        """Keep the status file's live counts fresh for external watchers."""
        try:
            while handle.overall == "running":
                await asyncio.sleep(STATUS_FLUSH_INTERVAL)
                self._write_status_file(handle)
        except asyncio.CancelledError:
            pass

    def _finalize_if_done(self, handle: SearchHandle) -> None:
        if handle.overall == "done" and handle.finished_at is None:
            handle.finished_at = time.time()
        self._write_status_file(handle)

    def _write_status_file(self, handle: SearchHandle) -> None:
        payload: dict[str, Any] = {
            "owner_id": self._owner.owner_id if self._owner else None,
            "search_id": handle.search_id,
            "overall": handle.overall,
            "query": handle.query[:300],
            "time_range": {"from": handle.from_time, "to": handle.to_time, "timezone": handle.timezone},
            "created_at": datetime.fromtimestamp(
                handle.created_at, dt_timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "instances": {
                name: self._subjob_file_entry(sub)
                for name, sub in handle.subjobs.items()
            },
            "counts": dict(Counter(s.state for s in handle.subjobs.values())),
        }
        try:
            self._jobs_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = self.status_path(handle.search_id)
            # Atomic write so a watcher's grep never sees a half-written file.
            tmp = path.with_suffix(".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as out:
                json.dump(payload, out, indent=2, default=str)
            tmp.replace(path)
        except Exception:
            logger.exception("Failed to write search status file for %s", handle.search_id)

    @staticmethod
    def _subjob_file_entry(sub: SubJob) -> dict[str, Any]:
        entry: dict[str, Any] = {"state": sub.state}
        if sub.target is not None:
            entry["target_binding"] = _binding(sub.target.instance)
        for key in ("job_id", "job_state", "message_count", "record_count", "elapsed_seconds"):
            if key in sub.progress:
                entry[key] = sub.progress[key]
        if sub.error:
            entry["error"] = sub.error
        if sub.cache_id:
            entry["cache_id"] = sub.cache_id
        if sub.result_summary:
            entry["summary"] = sub.result_summary
        return entry

    def _reap(self) -> None:
        """Drop handles that finished more than HANDLE_RETENTION_SECONDS ago."""
        now = time.time()
        for sid, handle in list(self._handles.items()):
            if handle.finished_at and now - handle.finished_at > HANDLE_RETENTION_SECONDS:
                if handle.flusher is not None and not handle.flusher.done():
                    handle.flusher.cancel()
                self._handles.pop(sid)
                try:
                    self.status_path(sid).unlink(missing_ok=True)
                except OSError:
                    pass
                logger.debug("Reaped background search handle %s", sid)

    def _cleanup_orphans(self) -> None:
        """Best-effort deletion of Sumo jobs orphaned by a server restart."""
        if not self._orphaned_jobs:
            return
        orphans, self._orphaned_jobs = self._orphaned_jobs, []
        for instance_name, job_id, binding in orphans:
            task = asyncio.create_task(
                self._delete_orphan(instance_name, job_id, binding),
                name=f"orphan-cleanup:{job_id}",
            )
            self._cleanup_tasks.add(task)
            task.add_done_callback(self._cleanup_tasks.discard)

    @staticmethod
    async def _delete_orphan(instance_name: str, job_id: str, binding: str) -> None:
        try:
            safe_id(job_id, "job_id")
            target = registry.snapshot(instance_name)
            if _binding(target.instance) != binding:
                logger.warning("Skipping orphan %s: registration for %s changed", job_id, instance_name)
                return
            with bind_invocation(Invocation("orphan_cleanup", "{}", (target,), executing=True)):
                resp = await request(instance_name, "DELETE", f"/v1/search/jobs/{job_id}")
            # 404 = already gone (Sumo GC'd it) — success for our purposes.
            if resp.status_code < 400 or resp.status_code == 404:
                logger.info(
                    "Deleted orphaned search job %s on %s (from prior server run)",
                    job_id, instance_name,
                )
            else:
                logger.warning(
                    "Could not delete orphaned search job %s on %s: HTTP %d",
                    job_id, instance_name, resp.status_code,
                )
        except Exception as e:
            logger.warning(
                "Could not delete orphaned search job %s on %s: %s",
                job_id, instance_name, e,
            )


def sweep_job_files(
    jobs_dir: Path = JOBS_DIR,
    max_age_seconds: int = FILE_MAX_AGE_SECONDS,
) -> tuple[int, list[tuple[str, str, str]]]:
    """Startup sweep of the status-file directory. Pure file I/O — safe to
    call before the event loop exists.

    - Deletes finished files older than max_age_seconds (and unparseable ones).
    - Rewrites files still marked "running" by a provably dead server owner:
      flips overall to "done" and non-terminal sub-jobs to "lost", so
      background watchers from the previous session unblock instead of
      hanging forever.

    Returns (files_touched, orphans) where orphans is a list of
    (instance, sumo_job_id, credential binding) for manager.adopt_orphans().
    """
    if not jobs_dir.is_dir():
        return 0, []

    now = time.time()
    touched = 0
    orphans: list[tuple[str, str, str]] = []

    for path in jobs_dir.glob("sj_*.json"):
        if path.is_symlink():
            continue

        try:
            payload = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            try:
                path.unlink()
                touched += 1
            except OSError:
                pass
            continue

        if not isinstance(payload, dict):
            continue
        if payload.get("overall") != "running":
            try:
                if now - path.stat().st_mtime > max_age_seconds:
                    path.unlink()
                    touched += 1
            except OSError:
                pass
            continue

        # An old timestamp or PID is insufficient evidence of death. Legacy
        # files have no lock and are left untouched; never delete their jobs.
        owner_id = str(payload.get("owner_id", ""))
        with claim_abandoned(jobs_dir / "owners", owner_id) as claimed:
            if not claimed:
                continue
            # A different sweeper may have settled the file between our read
            # and claim. Only the lock holder's fresh read can authorize cleanup.
            try:
                payload = json.loads(path.read_text())
            except (OSError, json.JSONDecodeError):
                continue
            if (not isinstance(payload, dict) or payload.get("overall") != "running"
                    or payload.get("owner_id") != owner_id):
                continue
            instances = payload.get("instances", {})
            if not isinstance(instances, dict) or any(not isinstance(e, dict) for e in instances.values()):
                continue
            abandoned: list[tuple[str, str, str]] = []
            for name, entry in instances.items():
                if entry.get("state") not in TERMINAL_STATES:
                    entry["state"] = "lost"
                    job_id, binding = entry.get("job_id"), entry.get("target_binding")
                    if job_id and binding:
                        abandoned.append((name, str(job_id), str(binding)))
            payload["overall"] = "done"
            payload["note"] = "Server owner exited or restarted mid-search; in-flight sub-jobs were lost. Re-run start_search."
            payload["counts"] = dict(Counter(e.get("state", "unknown") for e in instances.values()))
            try:
                tmp = path.with_suffix(".tmp")
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as out:
                    json.dump(payload, out, indent=2, default=str)
                tmp.replace(path)
                touched += 1
                orphans.extend(abandoned)
                logger.info("Marked abandoned background search %s as lost", payload.get("search_id", path.name))
            except OSError:
                logger.exception("Failed to rewrite stale status file %s", path)

    return touched, orphans


# Global singleton, mirroring cache.py's pattern.
manager = SearchJobManager()
