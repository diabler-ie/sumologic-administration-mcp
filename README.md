# sumologic-administration-mcp

MCP server for the Sumo Logic REST API, built for fleet-wide operations across
many customer instances. Exposes Sumo Logic search, collector management,
parsers, FERs, dashboards, monitors, and the full Cloud SIEM (CSE) surface —
rules, insights, signals, entities, match lists, suppress lists, log mappings,
and rule tuning expressions — as MCP tools.

The server is built around a few patterns that make agent-driven fleet
operations safer and more efficient than the raw REST API:

- **Parallel multi-instance fan-out.** Any tool can run against `all` or a
  comma-separated list of registered instances in one call.
- **Profile-guided result cache.** List tools return a schema profile and a
  `cache_id`; agents project the fields they need instead of dragging every
  list response through the context window.
- **Human approval for destructive operations.** Tools marked `[WRITE]` route
  through an Azure Logic Apps approval workflow with Teams cards.

## Install

```bash
git clone https://github.com/diabler-ie/sumologic-administration-mcp.git
cd sumologic-administration-mcp
uv sync
```

Then register the MCP server with your client. For Claude Code:

```bash
claude mcp add sumologic-mcp -- uv --directory /path/to/sumologic-administration-mcp run sumologic-mcp
```

The import package, console script, and config directory keep the shorter
`sumologic-mcp` name; only the distribution and repository are called
`sumologic-administration-mcp`.

## Quick start

### Register an instance

```
register_instance(
  name="acme-corp",
  access_id="suXXXXXXXXXX",
  access_key="...",
)
```

Deployment region is auto-detected by probing with the credentials. Pass
`deployment="us2"` (or `eu`, `au`, `de`, etc.) to skip the probe.

Credentials persist at `~/.sumologic-mcp/instances.json` (mode `0600`) and
load on subsequent server starts.

### Single-instance call

```
list_collectors(instance="acme-corp")
```

### Fleet-wide fan-out

```
list_collectors(instances="all")
list_collectors(instances="acme-corp,globex,initech")
```

When `instances` is set, `instance` may be omitted (and is ignored if given)
and the tool is executed in parallel against every listed instance. WRITE
tools with per-instance ID arguments (`delete_rule`, `update_collector`, ...)
are the exception — their signatures still require `instance`; pass it
alongside `instances`, which wins when both are set. A call that provides
neither `instance` nor `instances` is an error, never a quiet default. Results come back
in a single envelope keyed by instance name with per-instance success/error
status. Concurrency is bounded by `SUMO_MAX_CONCURRENT` (default 10).

### Profile-guided cache

List tools don't return raw items. They return a schema profile (field names,
types, presence rates, sample values) and a `cache_id`. Pull only what you
need:

```
list_rules(instance="acme-corp")
# returns { cache_id: "rules_acme-corp_...", source, item_count: 482, schema: [...], sample: {...}, file: "/tmp/.../rules_acme-corp_....json" }

query_cached(
  cache_id="rules_acme-corp_...",
  fields="id,name,enabled,tags",           # comma-separated or a JSON array of strings
  filter='{"enabled": true}',              # JSON object; see the tool docstring for the grammar
)
```

Cache entries live for 10 minutes (TTL) or until the cache hits 100 MB total,
whichever comes first. Use `list_caches` to see active entries.

Every entry is also mirrored to an on-disk JSON file (the `file` path in the
profile and `query_cached`/`list_caches` responses) under a private
`sumologic-mcp-cache/` subdir of the OS temp dir. Run jq/python against it for
aggregation, distinct values, sorts, or cross-cache joins the `query_cached`
filter grammar can't express — a mirror outlives the in-memory TTL and
server restarts. Mirrors carry customer log/config data, so retention is
bounded (2026-08-28 port from qualys-mcp): on every store (and at startup)
the server sweeps mirrors older than `SUMO_MCP_CACHE_MIRROR_TTL_SECONDS`
(default 24h) and enforces a `SUMO_MCP_CACHE_MIRROR_MAX_BYTES` total-size
cap (default 1 GB, oldest-first; files younger than the in-memory TTL are
never removed). A single result bigger than the cap is not mirrored at all.
Set `SUMO_MCP_CACHE_DIR` to relocate the mirror root.

## `[READ]` vs `[WRITE]`

Every tool docstring starts with `[READ]` (safe, idempotent) or `[WRITE]`
(mutates Sumo Logic state). The flag is enforced at server import time: a
`[WRITE]` tool wrapped by `@multi_instance` must also carry the `@write_tool`
marker from `util.py`, or the server refuses to start.

## Approval workflow

WRITE tools fall into three tiers:

1. **No decorator** — runs autonomously. Reserved for low-risk writes the
   agent should be free to chain (none in the tree at the moment; the
   convention is that every WRITE gets at least tier 2).
2. **`@confirm_with_user`** — soft tier, ENFORCED server-side since
   2026-08-28 (ported from qualys-mcp; the marker alone was advisory, so a
   direct client or prompt-injected agent could run soft-tier writes with no
   confirmation). The decorator now wraps the tool and injects a
   `confirm_token` parameter: a call without the token performs NO write —
   it returns `status: "confirmation_required"` plus a single-use token
   (10-minute TTL) bound to a SHA-256 fingerprint of the exact tool and
   arguments (credential-shaped values are redacted in the echo but still
   bound). The agent shows the action to the user, gets an explicit OK in
   chat, and repeats the call with `confirm_token`. The gate sits OUTSIDE
   `@multi_instance`, so one confirmation covers a whole fan-out batch and
   the `instances` argument is part of the binding. This prevents accidental
   one-call execution but is not authenticated proof of human approval —
   ops needing a real human gate belong on tier 3. Used for create/add
   tools where Teams approval would be excessive (e.g.
   `add_match_list_items`).
3. **`multi_instance_write(...)`** (in `multi.py`) — hard tier. Sends one
   Teams approval card per call regardless of how many instances the fan-out
   targets, then runs `apply_one(name)` per target on approval. Used for
   destructive or audit-relevant writes (delete/update/override of rules,
   collectors, partitions, log mappings, etc.). The irreversible tools
   (collector deletes, partition update/decommission, scheduled-view
   update/disable, rule deletes) capture the target's identity per instance
   BEFORE the card is sent — the approver sees names, not bare per-instance
   IDs — and re-fetch it immediately before each mutation, aborting that
   instance on any drift (2026-08-28 TOCTOU port from qualys-mcp: approval
   is human-paced, and the approval covers what the card said, not whatever
   the target became while the card sat waiting).

A few tools call `submit_for_approval(execute=...)` directly instead of going
through `multi_instance_write` — they need per-instance lookup logic before
the fan-out (the user-management tools in `users.py`).

Both tiers use a shared `PreparedAction` and `ActionRunner`. Before any
preflight request, the tool captures its resolved targets and immutable
registrations. The review includes those bindings and the complete requested
arguments, with credential values redacted. Replacing or removing a registration
invalidates pending actions; changing membership of `instances="all"` requires
a new confirmation. A write cannot pass the HTTP client before its gate opens.
Auto mode still runs these target checks.

User update/delete cards use the resolved email and reject conflicting
`user_id`/`email` selectors. Parser update/delete/lock/unlock cards include each
target's name, full path, and version; update cards also include the proposed
parser logic and local stanzas. These identities are checked again before the
write. See [execution and runtime design](docs/execution-and-runtime.md) for
the contracts and remaining limits.

`create_user` and `update_user` also verify supplied role IDs through
`GET /v2/roles/{id}`. Each ID must resolve to the same role name, capabilities,
product-specific search filters, and view restrictions on every instance that
will receive the assignment. The approval card shows those definitions, and
each target is rechecked before writing. Missing, unreadable, or incomplete
role definitions block assignment, including in auto mode.
Capability/view ordering, membership, descriptions, and timestamps do not cause
false mismatches. Updating other user settings without supplying `role_ids`
preserves each user's current roles without requiring role lookups.

### Runtime ownership

`create_server()` registers tools without reading credentials, writing logs, or
sweeping files. The server lifespan loads configuration and starts recovery;
shutdown cancels owned searches and approval workers and closes HTTP clients.
Pending approvals are abandoned on shutdown and are never replayed on restart.

Each background search records a unique owner whose OS file lock is held for
the process lifetime. Startup recovery only settles searches after acquiring
that owner's released lock. A second live server's searches are left alone.
Orphan deletion also requires the original endpoint/credential binding. Legacy
running status files without ownership information are left untouched because
their ownership cannot be established safely. A fleet search resolves relative
time bounds once at submission, preserving its timezone while jobs queue.

Approval signals now live in `SUMO_MCP_CONFIG_DIR/signals/`; existing signals in
the old OS-temp directory are not moved or swept. Use the `watch_command`
returned by each operation rather than constructing paths.

### Approval mode

`SUMO_MCP_APPROVAL_MODE` selects the decision source for every WRITE gate. It
is parsed once, when the server is constructed, and an unknown value refuses
to start.

- `enforce` (default): every WRITE goes through its gate — the soft tier's
  `confirm_token` round-trip or the Teams card. There is no per-tool bypass
  and no environment switch that disarms a single tier.
- `auto`: the testing mode. The same pipeline runs — prepared-action binding,
  pre-card identity capture, pre-mutation re-verification, pending entry,
  single-use runner claim, signal file — but an auto-approver stands in for
  the human, synchronously, and the action result comes back inline under
  `data.action_result`. Every gated response is stamped `approval_mode:
  "auto"`, the server log carries a WARNING banner, and the server
  instructions tell the model it is talking to a testing server. `auto`
  refuses to start unless `SUMO_MCP_CONFIG_DIR` names a non-default registry,
  so it can only reach tenants you registered for testing.
- `auto-all-tenants`: `auto` without the registry restriction, for a one-off
  bulk job in a dedicated shell. Never put it in a config file or a shell
  profile.

The recommended setup is two client registrations: the production server with
no mode set and the default registry, and a test server with
`SUMO_MCP_APPROVAL_MODE=auto` and `SUMO_MCP_CONFIG_DIR=~/.sumologic-mcp-test`
whose registry holds only sandbox tenants. Enable whichever you are using.

The following operations cannot be reverted from the Sumo UI. They are
ordinary hard-tier tools — one Teams card per call in enforce mode — but the
list is kept so approvers know which cards deserve a second look:

- `update_partition`, `decommission_partition` — partition retention/deletion
- `update_scheduled_view` — view retention reductions delete view data
- `disable_scheduled_view` — permanent; the view's index name is burned forever
- `delete_collector`, `delete_collectors_batch` — collector deletion (no soft-delete)
- `delete_rule` — CSE rule deletion (user-created rules are gone permanently)
- `delete_user` — user record deletion
- `create_service_account` — creates a machine identity for API automation
- `create_service_account_access_key` — mints long-lived API credentials (secret returned once)
- `delete_service_account` — the account and all of its keys are gone

## Environment variables

| Variable | Default | Meaning |
| --- | --- | --- |
| `SUMO_LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |
| `SUMO_MAX_CONCURRENT` | `10` | Max parallel per-instance calls in a fan-out |
| `SUMO_MCP_REQUESTS_PER_SECOND` | `4` | Local per-access-key token bucket; Sumo's upstream rate limit is per user; 0 disables |
| `SUMO_MCP_MAX_IN_FLIGHT` | `10` | Per-access-key cap on concurrent requests (Sumo allows 10); 0 disables |
| `SUMO_MCP_APPROVAL_MODE` | `enforce` | `enforce`, `auto` (testing: every WRITE auto-approves through the same pipeline; requires a non-default `SUMO_MCP_CONFIG_DIR`), or `auto-all-tenants` (per-shell, one-off jobs only). Unknown values refuse to start |
| `SUMO_MCP_CACHE_MIRROR_TTL_SECONDS` | `86400` | Mirror age-out; 0 disables the age bound |
| `SUMO_MCP_CACHE_MIRROR_MAX_BYTES` | `1000000000` | Total mirror disk cap (oldest-first eviction); 0 disables |
| `MCP_APPROVAL_WORKFLOW_URL` | from `~/.sumologic-mcp/approval.json` | Azure Logic Apps workflow URL |
| `MCP_APPROVAL_TEAMS_CHANNEL_URL` | from `~/.sumologic-mcp/approval.json` | Teams channel to post approval cards into |
| `MCP_APPROVAL_STATUS_URL` | from `~/.sumologic-mcp/approval.json` | Status endpoint polled for the human decision (the trigger returns 202 immediately) |
| `MCP_APPROVAL_TIMEOUT` | `1800` (s) | How long to poll the status endpoint for a decision before giving up |
| `MCP_APPROVAL_POLL_INTERVAL` | `5` (s) | Status-poll interval |
| `SUMO_MCP_CONFIG_DIR` | `~/.sumologic-mcp` | Where instances.json, approval.json, `jobs/`, `signals/` and server.log live |
| `SUMO_MCP_CACHE_DIR` | OS temp dir | Root for the `sumologic-mcp-cache/` mirror directory |

## Reference docs

The server publishes domain reference material as MCP resources under
`sumo://reference/`. Read them from the client when working in unfamiliar
territory:

- `sumo://reference/query-language` — Sumo Logic search query syntax
- `sumo://reference/cloud-siem` — Cloud SIEM investigation workflow
- `sumo://reference/cse-rules` — CSE rule types, fields, expression syntax
- `sumo://reference/cse-rules-syntax` — CSE expression DSL details
- `sumo://reference/script-actions` — Custom Insight Script Action config
- `sumo://reference/api-response-schemas` — common API response shapes
- `sumo://reference/api-gotchas` — known footguns (rule ID portability, log mapping ID portability, etc.)
- `sumo://reference/limitations` — what the server can't (yet) do

Open defects and feature gaps observed in use are tracked in
[`KNOWN_ISSUES.md`](KNOWN_ISSUES.md).

## Development

```bash
uv sync --frozen
uv run --frozen pytest -q
uv run --frozen pyright
uv build
```

After adding or removing tools, regenerate the golden file enforced by
`tests/test_smoke.py`:

```bash
uv run python scripts/update_tool_golden.py
```

### Layout

```
src/sumologic_mcp/
  server.py              FastMCP entrypoint, auto-discovers tool modules
  config.py              Instance registry, deployment URLs
  actions.py             Immutable prepared writes and single-use execution
  client.py              Async HTTP with retry, rate-limit, search-job pagination
  cache.py               TTL+size-bounded in-memory cache with schema profiling
                         + OS-temp JSON mirrors for CLI aggregation (jq/python)
  multi.py               @multi_instance decorator + multi_apply helper
  approval.py            Azure Logic Apps approval workflow + signal-file watcher
  search_jobs.py         Background search manager (start_search) + status files
  ownership.py           OS locks for search ownership and safe recovery
  util.py                @tool_safe, @write_tool, format_response, safe_id, parse_time
  resources/             Markdown reference docs published at sumo://reference/
  tools/                 29 tool modules, auto-discovered via pkgutil.iter_modules
```

## Maintaining this project

The repository was published without its development history, so the
reasoning that would normally live in commit messages lives in the tree.
Three files carry it:

| File | What it holds | When you touch it |
|---|---|---|
| `docs/decisions.md` | The "why" behind code that looks redundant or overengineered, keyed by function, constant, or field name | Before removing or refactoring such code, and whenever you add code that exists because of an observed API behavior, field incident, or review finding |
| `KNOWN_ISSUES.md` | Open defects and feature gaps, with the intended fix | When you find a bug you are not fixing now, and when you fix one (remove the entry; if the fix encodes a constraint, add it to `docs/decisions.md` on the way out) |
| `src/sumologic_mcp/resources/*.md` | API behavior the model needs at runtime (gotchas, schemas, query language) | When you verify a new API behavior live; date the claim |

`CLAUDE.md` is the same material arranged for an AI coding agent working in
the repo. Keep it in step with this section, but this section is the one a
human maintainer should be able to work from alone.

### Before changing something that looks wrong

1. Search `docs/decisions.md` for the name of the function, constant, or
   field. Much of what looks overengineered in `cse_rules.py`, `client.py`,
   and the approval layer is scar tissue from Sumo Logic API behavior that
   was observed, not inferred.
2. If an entry exists, the constraint it records has to be shown to no
   longer apply before the code goes. Update or remove the entry in the
   same change and say why.
3. If no entry exists, the pattern is fair game.

### Recording a decision

Add an entry under the matching section of `docs/decisions.md` in the same
change as the code. The shape is:

```
- **`the_function_or_constant`** — the constraint that was observed; what
  broke without it (verified YYYY-MM-DD when a date anchors live behavior).
```

Lead with the token a reviewer would grep for. State the constraint, then
the failure. Keep dates only when they anchor a live-verified API behavior.
For a constraint that is very local, an inline comment at the site is fine
instead, but a comment does not survive a refactor the way the file does.

Never put tenant names, ticket numbers, people, hostnames, or internal URLs
anywhere in this repository, including commit messages. Example identifiers
are placeholders (`acme-prod`, `user@example.com`, RFC 1918 addresses).

### The checks that enforce the conventions

Several tests are sweeps over every registered tool rather than tests of
one function. A new tool that fails one of them is the sweep working, not a
flaky test:

- `tests/test_strict_args.py` — every tool rejects unknown arguments.
- `tests/test_write_markers.py` — `[WRITE]` docstrings and `@write_tool`
  agree, every write has a guard tier, decorator order is correct, and
  every hard-tier write captures object identity or sits in an explicit
  exemption list with a reason.
- `tests/test_identity_guard_fanout.py` — every `*_id` / `*_ids` parameter
  has its own identity guard or an explicit prohibition on fan-out.
- `tests/test_smoke.py` — the golden tool list, and the FastMCP internals
  the server depends on.

Before opening a change: `uv run pytest -q`, `uv run pyright`, and a secret
scan over the change. gitleaks scans different things depending on the
flag, so match it to where the change currently lives:

```
gitleaks git --pre-commit        # unstaged edits only
gitleaks git --staged            # what `git add` has queued
gitleaks git --log-opts=main..   # commits not yet on main
```

### Publishing a release

Development happens in a private repository with full history. The public
repository receives one squashed snapshot per release, so author identities,
commit messages, and removed files never leave the private side. Run
`scripts/publish.sh` from a clean, committed source tree: it runs the tests,
rebuilds a persistent clone of the mirror from `git archive HEAD`, scans the
result with gitleaks plus a word list kept outside the repository, refuses
to commit under a non-noreply address, and pushes. `--dry-run` stops before
the push; `-m` overrides the generated message, which otherwise lists the
private commit subjects since the last publish. See the script header for
the environment variables.

### The design rule behind most of the code

Every layer this server talks to has been observed to prefer silence over
failure: unknown tool arguments were dropped, the Collector API ignores
unknown filter values and returns the full set, Sumo search silently
no-ops predicates it cannot evaluate on CSE indexes, and the CSE backend
answers malformed input with opaque 500s. The rule that follows is that any
input which cannot take effect must produce an error or a warning, never a
quiet default. Validate client-side against known values, assume the
upstream API will not reject bad input, and echo the exact composed query
in the response. `docs/decisions.md` § Tool plumbing lists the helpers
that exist for this (`parse_id_list`, `parse_bool_arg`,
`enforce_strict_tool_args`, `lint_query`).
