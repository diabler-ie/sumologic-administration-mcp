# sumologic-mcp

MCP server for the Sumo Logic REST API. Supports multi-instance deployments with parallel fan-out across 10+ instances.

## Tech stack

- Python 3.10+, FastMCP, httpx (async), hatchling build backend
- Package manager: `uv`
- Testing: pytest + pytest-asyncio (asyncio_mode = "auto")

## Commands

```bash
uv sync                    # install dependencies
uv run pytest              # run tests
uv run pytest -v           # verbose
sumologic-mcp              # run server (stdio transport)
```

## Environment variables

- `SUMO_LOG_LEVEL` — DEBUG, INFO (default), WARNING, ERROR
- `SUMO_MCP_CONFIG_DIR` — override the config directory (default `~/.sumologic-mcp`); covers instances.json, approval.json, `jobs/`, `signals/`, and server logs
- `SUMO_MAX_CONCURRENT` — max parallel instance calls (default: 10; floored at 1 — 0 used to build `Semaphore(0)` and hang every fan-out)
- `SUMO_MCP_APPROVAL_MODE` — `enforce` (default), `auto`, or `auto-all-tenants`. Parsed ONCE in `create_server()` (`approval.configure_mode_from_env()`) and published as `approval.mode`; every gate reads that object. `auto` is the testing mode: the same write pipeline runs, decided by `_auto_decide` inline, result returned under `data.action_result`, responses stamped `approval_mode: "auto"`; it refuses to start against the default config dir. Unknown values refuse to start. The two retired switches (`SUMO_MCP_BYPASS_APPROVAL`, `SUMO_MCP_BYPASS_IRREVERSIBLE`) are ignored. Before collection, conftest normalizes the env var to enforce; per-test behavior uses `approval.mode` (conftest default: auto)
- `SUMO_MCP_CACHE_MIRROR_TTL_SECONDS` / `SUMO_MCP_CACHE_MIRROR_MAX_BYTES` — mirror retention: age-out (default 86400) and total disk cap with oldest-first eviction (default 1GB); 0 disables a bound

## Configuration

Instance credentials persist at `~/.sumologic-mcp/instances.json` (mode 0o600). Registered at runtime via `register_instance` tool.

## Architecture

### Three layers

1. **Server & registration** (`server.py`) — FastMCP on stdio, auto-discovers tool modules via `pkgutil.iter_modules()`
2. **Core infrastructure** — `config.py` (instance registry, deployment URLs), `client.py` (async HTTP with retry/rate-limit), `cache.py` (in-memory with schema profiling, 10min TTL, 100MB limit; each entry also mirrored to an OS-temp JSON file for CLI analysis — `sweep_mirrors` bounds mirror retention by age and total size on every store and at startup, never touching files younger than the in-memory TTL; a single result over the disk cap is not mirrored at all), `approval.py` (the two enforced write gates: `check_confirmation` — soft-tier single-use confirm_token bound to tool+arguments, injected by the `confirm_with_user` decorator — and human approval via Azure Logic Apps), `multi.py` (`@multi_instance` decorator for fan-out)
3. **Domain tools** (`tools/`, 29 modules) — search, collectors, parsers, FERs, monitors, dashboards, scheduled views, CSE rules/entities/insights/match lists/suppress lists/log mappings/tuning expressions, users, orgs

`actions.py` now owns immutable invocation/target snapshots and the single-use
runner shared by both approval tiers. `tool_safe` captures a WRITE invocation
before preflight; the HTTP client validates the captured registration and
refuses mutations until the runner enables execution. Keep mutations inside
the existing gate adapters. Adding a new WRITE without `tool_safe`/`write_tool`
and a recognized policy fails server construction. Domain tools still own
their API payloads and object identity/baseline checks. See
`docs/execution-and-runtime.md` for details and limits.

`server.create_server()` only registers tools/resources. Configuration loads,
file logging, and sweeps belong to `server_lifespan`, which also shuts down
approval workers, searches, and shared HTTP clients. Runtime registries and
caches remain process singletons; use one running server lifespan per process.

### Key patterns

- **Tool registration**: each module exports `register_tools(mcp)`, auto-discovered at startup
- **Multi-instance fan-out**: `@multi_instance` decorator adds `instances` param, executes across all registered instances in parallel with semaphore
- **Profile-guided cache**: list tools return `cache_id` + schema profile; use `query_cached(cache_id, fields, filter)` for selective retrieval. The profile's `file` path is an on-disk mirror (`cache_file_dir()`, OS temp) for jq/python aggregation — use it for count-by/distinct/sort/joins the filter grammar can't express; it outlives the TTL
- **[READ]/[WRITE] convention**: tool docstrings mark safety level; WRITE tools may route through approval workflow
- **Background searches**: `search_jobs.py` manager runs `start_search` jobs as asyncio tasks that outlive the tool call; status files at `~/.sumologic-mcp/jobs/<search_id>.json` give external watchers push semantics via `watch_command`. `ownership.py` holds a unique OS lock for each manager. Recovery must acquire the released owner lock before marking a running file lost; never infer death from age or a PID. Legacy files with no ownership evidence are skipped. Orphan cleanup checks the original endpoint/credential binding. Resolve relative search bounds once when the handle is created, before queueing any sub-jobs.

### MCP resources

Static reference docs served at runtime under `sumo://reference/` — query language, cloud SIEM, CSE rules, CSE expression syntax, API response schemas, API gotchas, limitations.

## Testing

- The suite is hermetic: `tests/conftest.py` points `SUMO_MCP_CONFIG_DIR` and `SUMO_MCP_CACHE_DIR` at a throwaway directory BEFORE any `sumologic_mcp` import, installs synthetic registrations, and forbids socket connections. Imports no longer load config or sweep state. Keep new state paths behind those two variables. `test_prepared_actions.py` exercises registered tools through HTTPX MockTransport with real gates; `test_runtime_ownership.py` exercises process locks, queued search windows, registration publication, and shutdown.
- Golden file (`tests/tool_names_golden.json`) enforces stable tool surface — update with `uv run python scripts/update_tool_golden.py` after intentional tool changes

## Approval workflow

Soft tier: the `confirm_with_user` decorator (approval.py) is an ENFORCING
wrapper since 2026-08-28 (ported from qualys-mcp — the bare marker was
advisory only). It appends a `confirm_token` keyword parameter to the
tool's exposed signature and gates execution through `check_confirmation`:
a call without the token executes nothing and returns a single-use token
(10-min TTL) bound to a SHA-256 fingerprint of tool+arguments
(credential-shaped argument values are redacted in the echoed parameters
but still bound); the repeated identical call with the token executes.
The decorator sits OUTSIDE `@multi_instance`, so one confirmation covers
the whole batch; the resolved instance set and registration revisions are also
part of the binding, including creates with no ID arguments. Two-step
acknowledgement, not authenticated human approval — the human gate is the
Teams tier. In auto mode (`SUMO_MCP_APPROVAL_MODE=auto`) the gate
auto-approves and the tool's result is stamped `approval_mode: "auto"`.

Hard tier: WRITE tools route through `multi_instance_write` (in `multi.py`), which sends
one Teams approval card and fans out execution across target instances on
approval. A few tools with bespoke per-instance lookup logic (`users.py`) call
`submit_for_approval` directly. The retired `@with_approval` decorator should
not come back — stacking it under `@multi_instance` sent N cards for a single
fan-out call (see `docs/decisions.md` § Approval workflow).

There is no per-tool bypass. `SUMO_MCP_APPROVAL_MODE` is the only switch:
`enforce` arms every gate; `auto` is the testing mode that auto-approves
through the same pipeline (pending entry, runner claim, signal file) and
refuses the default registry. The irreversible operations are listed in
`README.md` § Approval mode so approvers know which cards matter most.

TOCTOU rule (2026-08-28 port from qualys-mcp): an `apply_one`/`execute`
closure must not trust state inspected before the card was approved.
The irreversible tools capture per-instance identity BEFORE the card
(collector name, partition name + changed-field baseline, scheduled-view
indexName + baseline, CSE rule name — IDs are per-instance, so the card
must show names) and re-fetch immediately before each mutation, aborting
that instance on any drift with a "NOT executed — re-run for a fresh card"
error. A target that vanished between card and click is a reported no-op,
never a blind delete. delete_collectors_batch additionally refuses IDs that
did not exist at card time (not covered by the approval) and caps
ids x instances at `_BATCH_DELETE_MAX_LOOKUPS` so the card stays
reviewable. When adding a new irreversible tool, follow this pattern.

The pattern is a one-liner since 2026-09-03: `capture_identities(targets,
fetch_label, what=...)` in `multi.py` resolves what an ID names on every
target before the card (returning an error envelope — and sending NO card —
if any target cannot be resolved), `verify_identity(...)` re-checks
immediately before each mutation (`vanished_is_noop=True` for deletes),
`label_fetcher(path, extract)` builds the per-target GET, and
`identity_drift_error(...)` gives tools that already hold the fresh object
the same message. Every ID-addressed write tool now uses it — update_rule,
override_rule, FERs, log mappings, monitors, collectors/sources — and the
card `parameters` carry the names (and the actual `changes` for update
tools; a card that only shows an ID is not reviewable).

User role assignments use `_capture_role_assignments` / `_verify_role_assignments`
in `users.py`. `create_user` and role-bearing `update_user` calls resolve every
supplied ID with `GET /v2/roles/{id}`: v1 does not expose the full per-product
filters and view restrictions. Names, capabilities, all three product filters,
selectionType, and selectedViews must match across actual assignment targets.
Capability/view order is immaterial; descriptions, membership, and metadata are
excluded. Require complete definitions, show them in the approval card, and
recheck each target before mutation even in auto mode. A failed role
GET is a precondition failure, never an ambiguous user write to reconcile.
Updates that omit role_ids keep the current per-user roles without role reads.

Soft-tier (`@confirm_with_user`) tools addressed by a per-instance ID get
the same protection from `@identity_guard(param, path, extract)` (util.py,
applied inside `@multi_instance`): before an `instances=` fan-out, the ID
is resolved on every target and the fan-out is refused when any target
lacks the object or the labels disagree — in confirmation phase one (the
per-target labels appear as `identity_preview`) and again at execution. The
preview is part of the confirmation-token fingerprint and the execution
check must equal the approved preview, so an all-target A→B rename/replacement
between confirmation and execution also fails closed. Use `many=True` for
comma-separated/JSON ID lists; every member is resolved independently.
Collector-scoped creates use `@fanout_requires("collector_name",
forbid=("collector_id",))` instead: fan-outs must be driven by
collector_name, resolved per target. The same marker forbids fan-out modes
whose secondary IDs have no reliable per-target label endpoint.
`tests/test_identity_guard_fanout.py` checks each individual `*_id` and
`*_ids` parameter for its own identity guard or explicit prohibition; one
guard on a multi-ID tool does not cover the others.

Execution requires an internally consistent decision payload:
`_decision_is_approved` demands `decision == "approve"` AND `approved is
True` AND a matching `correlation_id` when the payload carries one — a
contradictory payload is logged and treated as declined (2026-08-27 fix
ported from qualys-mcp). Pending approvals are NOT durable across server
restarts: the poll + execute die with the process, a card decided after a
restart is never executed, and `check_approval_status` says so for unknown
correlation IDs. Deliberate — replaying stale approved destructive actions
on startup would be worse.

## Design rule: no silent no-ops

Every layer this server touches has been observed to prefer silence over
failure: pydantic dropped unknown tool arguments (`extra='ignore'`), the
Collector API ignores unknown `filter` values and returns the full set,
Sumo search silently no-ops predicates it cannot evaluate on CSE indexes
(0 results / 0 bytes, no parse error), and the CSE backend answers
malformed `ruleIds` with an opaque 500. Seven bugs closed in July 2026
were all instances of this one failure mode; the open subset is tracked in
`KNOWN_ISSUES.md` and the closed ones in `docs/decisions.md`.

The rule: **any input that cannot take effect must produce an error or a
warning — never a quiet default.** When editing this server:

- **New params that feed query strings or API query-params**: validate
  against known values client-side and return a legible error. Assume
  the upstream API will NOT reject bad values. Patterns:
  `_COLLECTOR_TYPE_FILTERS` (collectors.py), `parse_id_list()` (util.py),
  `_severity_error()` (cse_insights.py), `parse_bool_arg()` (util.py —
  string booleans are "true"/"false"/"" only; `value.lower() == "true"`
  applied every typo as False, which deactivated users and disabled FERs).
- **Search-job time zones**: Sumo reads a job's `from`/`to` as wall-clock
  in its `timeZone`, so relative times are computed in that zone
  (`parse_time(value, tz)`) — never in UTC with a non-UTC zone attached
  (verified live 2026-09-03: that shifted a 12:00–14:00 window to
  17:00–19:00 UTC with America/Chicago). Any new tool that takes a
  timezone must pass it to `parse_time`.
- **Unknown tool arguments are rejected globally** —
  `enforce_strict_tool_args()` in server.py flips FastMCP's arg models to
  `extra="forbid"` before registration. `tests/test_strict_args.py`
  sweeps every registered tool; keep it passing across `mcp` upgrades.
- **Composed CSE queries are linted** (`query_lint.py`) for shapes
  verified to silently zero a scan: `lower()`/`upper()`, quoted-boolean
  compares, CamelCase scope fields, equality against `"[]"`/`""` on
  array fields, count-by on list-API-only fields. New silent-zero shape
  discovered → add a check and a test there.
- **Index semantics ≠ list-API semantics**: empty arrays do not
  serialize into the search index (the field is absent), and list-API
  object fields (`suppressed`) may not exist as index fields at all.
  Before documenting or composing a filter on an index field, verify its
  real serialization with `_index=... | count by <field>` on a live
  instance, and date the claim in `resources/*.md` — an unverified
  confident claim in cloud_siem.md is how the `suppressedreasons = "[]"`
  bug got into the builder.
- **Tools echo the exact composed query in their response.** Keep that:
  it is how every one of these bugs was diagnosed.

## Reviewing this code

Before recommending the removal or refactor of anything that looks redundant,
fragile, or overengineered, search `docs/decisions.md` for the function,
constant, or field name. Many patterns that look like overengineering are scar
tissue from observed Sumo Logic API behavior (the strip-then-PUT round-trip in
`update_rule`, the window-size enum table, the method-aware retry policy, the
per-tenant cookie jars). An entry there records the constraint; only recommend
removal if that constraint no longer applies, and say so in the entry.

The public repository has no commit history before its first release, so
`git log -S` is not a substitute. When a change exists because of an API
behavior, a field incident, or a review finding, record the why in
`docs/decisions.md` (or an inline comment at the site for very local
constraints) in the same change — not only in the commit message. When a
`KNOWN_ISSUES.md` entry is fixed and the fix encodes a constraint, move the
constraint to `docs/decisions.md` as the entry leaves.
