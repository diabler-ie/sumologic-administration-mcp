# Design decisions and regression notes

This file is the "why" behind code that looks redundant, fragile, or
overengineered. It replaces reading git history: the public repository was
published from a single commit, so the originating-commit archaeology that
used to live in commit messages lives here instead.

How to use it: when a pattern looks removable, search this file for the
function, constant, or field name. If an entry exists, the constraint it
records must be shown to no longer apply before the pattern is removed. If no
entry exists, the pattern is fair game.

How to add to it: when a change exists because of an observed API behavior,
a field incident, or a review finding, add an entry under the matching
section at the same time as the code. Lead with the code token a reviewer
would grep for, state the constraint, then what breaks without it. Dates are
kept when they anchor a live-verified API behavior. Tenant names, ticket
numbers, and people never go here. Reference `resources/api_gotchas.md` for
API mechanics rather than repeating them.

Entries that record an API fact also live in `src/sumologic_mcp/resources/`
so the model sees them at runtime; this file is for the code-side
consequence.

---

## HTTP client (`client.py`)

- **`ensure_success()` instead of `raise_for_status()`** — Sumo puts the
  real reason in the response body (`re-close`, `bad assignee`,
  `Invalid values provided for parameter "fields"`); `raise_for_status()`
  discards it and leaves only a status code. Every bare
  `raise_for_status()` was replaced in two sweeps (2026-06, 2026-09). A new
  one is a regression even if it works.
- **Method-aware retry policy (`_IDEMPOTENT` set, `WriteTimeout` in the
  ambiguous group)** — 429 and connect-phase failures (`ConnectError`,
  `ConnectTimeout`, `PoolTimeout`) retry for every method; gateway
  502/503/504 and read/write-phase failures retry only idempotent methods.
  A tuning-expression create has returned a gateway error after committing
  in the field; retrying the POST duplicated the write. `WriteTimeout` is
  ambiguous because async writes are buffered: the kernel can flush the
  full request after the client-side timeout fires. `ConnectTimeout` and
  `PoolTimeout` subclass `TimeoutException`, not `ConnectError`, which is
  why they are listed explicitly (they escaped the retry loop on attempt
  one before 2026-09-03).
- **429 with retries exhausted returns the response** rather than raising a
  contextless `RuntimeError`, and `Retry-After` may be an HTTP-date.
- **One `AsyncHTTPTransport` per `base_url`, one `AsyncClient` per
  `(base_url, access_id)`, credentials attached per request** — Sumo
  answers search-job calls with sticky session cookies and httpx keeps the
  jar on the client. With one client per `base_url`, tenant A's
  `JSESSIONID` was sent on tenant B's requests during a fan-out and the two
  polled each other's sessions (2026-10-10). Per-request auth is what makes
  credential rotation a no-op at the connection layer: re-registering an
  instance never `aclose()`s a pool other instances are using. Do not
  collapse the two layers.
- **`RequestPacer` keyed by access key, stored in a `WeakKeyDictionary`
  keyed by event loop** — Sumo limits each access key to 240 requests per
  minute and 10 concurrent; a fan-out plus five concurrent CSE pages plus a
  search-job poll loop can land on one key at once. The per-loop dictionary
  exists because asyncio primitives cannot be shared across loops; a
  short-lived loop takes its pacers with it. Every retry attempt takes a
  token, not just the first.
- **`detect_base_url` rejects unknown deployment codes** — the previous
  silent fallback to US1 registered instances against the wrong region.
- **URL-encode collector names, user emails, and role names in paths** —
  plus-addressed emails were silently dropping instances from fan-outs.
- **Early 401/403 detection with re-registration guidance** — a stale key
  otherwise surfaces as an opaque error deep in a fan-out.
- **`PaginatedResult` carries `truncated` through the cache** — callers
  must be able to see that a list is incomplete; `max_results` defaults
  were raised to 10000 on `list_collectors`, `list_rules`,
  `list_log_mappings` after silent truncation on a 500-collector instance.
- **`paginate_token` stops only on a null token, a repeated token, or a
  long run of empty pages** — not on a short page. `/v2/dashboards` returns
  short non-final pages, and empty pages can appear mid-stream while the
  token still advances. Exactly `max_items` with no further page is
  complete, not truncated.
- **`paginate_offset` for `list_sources`** — the API caps unpaginated
  listings at 100.
- **`list_fers` and `list_partitions` use token pagination** — the API
  ignores `offset` on those endpoints and returns page one repeatedly.

## Search jobs (`client.run_search_job`, `search_jobs.py`, `tools/search.py`)

- **`pendingErrors` / `pendingWarnings` accumulated across polls** — Sumo
  reports query-evaluation failures out-of-band: a query using an unknown
  function reaches DONE GATHERING RESULTS with 0 messages, and the only
  trace is `pendingErrors` in one poll's status body, cleared on the next.
  Errors with zero results return `status=error` with the backend message;
  errors alongside results, and warnings, append to `warning`. Without
  this the tool returned a clean "complete" with zero results (verified
  2026-08-26).
- **Relative `from`/`to` computed as wall-clock in the job's `timeZone`
  (`parse_time(value, tz)`)** — Sumo reads both bounds in that zone. UTC
  bounds with `America/Chicago` attached searched 17:00–19:00 UTC for a
  12:00–14:00 request (verified 2026-09-03). Any new tool taking a timezone
  must pass it through.
- **Timeout path sets an explicit partial-results warning, and later
  warnings never clobber an existing one** — `status="timeout"` used to
  carry aggregates that were silently undercounted. The 0-bytes blocks in
  `run_search` / `run_aggregation` skip when a warning is already set, and
  `cse_search` merges its warning instead of overwriting.
- **FORCE PAUSED results warn as partial.**
- **Job deletion is shielded** so a cancelled tool call still releases the
  job slot.
- **Auto result-type: an aggregation that scanned messages but produced 0
  records is an empty result, not a 400** — aggregate jobs retain no raw
  messages (`requiresRawMessages` defaults false), so the messages fallback
  returned `searchjob.raw.messages.not.available`.
- **The CSE-index 0-bytes-scanned warning is worded as deterministic, not
  transient** — the verified cause is a predicate Sumo cannot evaluate
  (unknown function, string-compared boolean, wrong-case field, keyword
  scope term), which is silently no-op'd. Earlier wording told the caller
  to retry.
- **0-bytes with `field=value` filters in scope suggests `sample_fields`**
  — the usual cause is a wrong field name (`EventCode` vs `eventID`).
- **`sample_fields` surfaces a rejected job's error** instead of "No
  messages found, widen from_time" — that message sent callers to retry a
  query that never ran.
- **Aggregation operator detection scans pipe segments only, with quoted
  spans stripped and word-boundary matching** — "by" was matching inside
  words and `count_distinct` / `median` / `stddev` were unrecognized.
- **`lint_query` runs on every query including `start_search`, attaches
  findings as a warning, never blocks** — a false positive costs nothing
  because the search still runs; by collection time a silently-zeroed
  background scan is indistinguishable from no data. Shapes it encodes are
  each live-verified with controlled pairs; see the no-silent-no-ops
  section of `CLAUDE.md` for the list and `query_lint.py` for the checks
  (`_index=*` selects no indexes; aggregating by `_index` zeroes the scan;
  `*` inside a quoted equality value is a literal asterisk).
- **One inline-vs-cache policy: `cache.search_result_response()` for every
  tool that returns job rows, `exceeds_inline_budget()` measured on the
  emitted form** — `run_aggregation`, `count_by_*`, and `top_errors` once
  returned rows inline at any size while `run_search` cached over 50KB; an
  88KB aggregation and an 80KB `await_searches` response blew the client's
  tool-result cap (2026-09-17). Fan-outs can still add up, so
  `SearchJobManager.spill_inline_results` moves the largest sub-jobs to the
  cache until the response fits.
- **`cache.MAX_LIVE_TTL` (30 min) bounds both `ASYNC_RESULT_TTL` and the
  mirror sweep** — background results live longer than the 10-minute
  default because collection is deferred by design; `sweep_mirrors` once
  guaranteed only `DEFAULT_TTL`, so a mirror could vanish while the entry
  was still live. `store()` refuses a TTL above the constant so the
  invariant cannot drift.
- **`cancel()` detects a never-started coroutine (`CORO_CREATED`) and
  records "cancelled" itself** — a task cancelled before entering its
  coroutine never runs the `CancelledError` handler or `finally`, so the
  sub-job stayed "queued" and the watch loop spun until the reaper ran.
- **Ownership locks (`ownership.py`)** — recovery must acquire the released
  owner lock before marking a running status file lost; age or PID are not
  evidence of death. See `docs/execution-and-runtime.md`.
- **Relative search bounds resolve once when the handle is created**, before
  any sub-job is queued, so every instance in a fan-out searches the same
  window.

## Cache (`cache.py`, `tools/cache_tools.py`)

- **`store_and_profile` combines source warnings before storing the entry.**
  A dashboard result can hit the cap and miss a library folder at the
  same time. Merging the folder warning by key used to erase the cap
  explanation. Carry both through `profile` and `query_cached`. Reaching
  the last cached page says nothing about unfetched source rows.
- **`query_cached` refuses responses over ~5 MB with a structured error
  carrying `avg bytes/item` and a recommended limit** — the MCP stdio
  transport crashes (`Connection closed -32000`, manual reconnect) somewhere
  between 7.3 MB and 8.8 MB serialized. Compact serialization (no indent)
  is deliberate: it is ~28% smaller on heavy projections.
- **Entries over the 100 MB cap are refused with a pointer at the disk
  mirror; negative `offset`/`limit` are hard errors** — oversized entries
  were being logged and stored anyway, and negative slices returned
  valid-looking wrong rows (2026-08-27 review).
- **Mirrors go to a private OS-temp directory (`ensure_private_dir`,
  0o700 dir, 0o600 files, tmp + atomic rename); the server never deletes
  them except through `sweep_mirrors`** — the point of a mirror is to
  outlive the in-memory TTL and a server restart so an agent can run jq or
  python over it. A write failure is `file_warning` in the profile, never a
  silent omission. A single result over the size cap is not written at
  all.
- **The store-path sweep is throttled to `SWEEP_MIN_INTERVAL_SECONDS`
  (60s)** — unthrottled, a 37-instance fan-out stat'ed the whole mirror
  directory 37 times in a second. Startup sweeps always run.
- **Filter grammar raises on unknown operators, list values, and invalid
  regexes** — a dunder key like `name__icontains` used to be treated as a
  literal field name (matched nothing) while an unrecognized operator dict
  was skipped entirely (matched everything) while looking applied.
  Warnings flag filter keys that resolve on no item and equality values
  containing `*` (matched literally).
- **`fields` and filters resolve dotted paths through nested objects and
  list indexes; exact top-level keys containing dots win** — dotted
  requests were silently dropped before 2026-07-15.
- **`_parse_fields` accepts comma-separated or a JSON array of strings;
  bracket/quote junk is a hard error** — see the JSON-array-string note
  under Tool plumbing.

## Tool plumbing (`util.py`, `server.py`, `multi.py`)

- **`mcp[cli]>=1.0.0,<2` in `pyproject.toml`** — mcp 2.0 renamed
  `FastMCP` to `MCPServer` and moved it out of `mcp.server.fastmcp`,
  which every tool module and `test_smoke.py` import from. An unpinned
  relock resolved to 2.3.0 and nothing imported (verified 2026-10-27).
  Lifting the pin is a migration, not a version bump.
- **`@tool_safe` is the only outer exception handler; tool bodies have no
  wrapping `try/except`** — it uses `logger.exception` so stack traces
  survive in the file log. Inner blocks that did the same with
  `logger.error` lost the trace and were removed in two sweeps (93 blocks).
  Specific-exception catches (`json.JSONDecodeError`, `ValueError`,
  cache-miss `KeyError`), per-instance partial-success aggregation, and
  `finally` cleanup are the exceptions that stay.
- **`@write_tool` sets `fn._is_write`; `@multi_instance` and the server
  raise at import time if the `[WRITE]` docstring marker and the decorator
  disagree, and every write tool must carry a guard tier** — the write
  envelope used to be detected by `"[WRITE]" in fn.__doc__`, which made the
  docstring load-bearing (a typo or `python -OO` silently downgraded the
  envelope). A write tool with neither Teams routing nor
  `@confirm_with_user` is autonomously invokable; `tests/test_write_markers.py`
  sweeps for it.
- **Decorator order is `@tool_safe` / `@confirm_with_user` / `@write_tool`
  / `@multi_instance`** — `@confirm_with_user` stacked inside
  `@multi_instance` on the six rule creators returned "succeeded: N" while
  nothing executed and issued N tokens (2026-09-03).
  `tests/test_write_markers.py` asserts the order via the exposed signature
  (`confirm_token` must follow `instances`).
- **`enforce_strict_tool_args()` flips FastMCP's shared `ArgModelBase` to
  `extra="forbid"` before registration** — pydantic's default dropped
  unknown arguments, so `time_range=` on a tool that takes `from_time=` ran
  the query with defaults and was misdiagnosed as an API-side index bug
  (2026-07-14). `tests/test_strict_args.py` sweeps every tool; keep it
  passing across `mcp` upgrades. `tests/test_smoke.py` also checks that the
  FastMCP internals the server reaches into (`_tool_manager._tools`,
  `Tool.fn`/`.description`, `ArgModelBase.model_config`) still exist.
- **`safe_id()` on every user-supplied path-segment ID** — URL path
  injection. Skipped only for int-typed collector IDs and server-returned
  IDs (`job_id`, `tail_id`).
- **`parse_id_list()` accepts comma-separated or JSON-array-of-strings and
  rejects bracket/quote/whitespace junk** — the JSON-array-as-string
  parameter shape has arrived three times (`rule_ids` 2026-07-15,
  `query_cached fields` 2026-07-27, `search_ids` 2026-07-29). Unparsed, a
  bracketed literal reached Sumo and came back as an opaque 500, or produced
  junk IDs that all failed lookup while the tool still answered success.
  `await_searches` / `check_searches` return `status=error` when every
  requested id is unknown.
- **`parse_bool_arg()` accepts only `"true"`, `"false"`, `""`** —
  `value.lower() == "true"` applied every typo as False, which deactivated
  users and disabled FERs.
- **`env_int` floors concurrency settings at 1** — `SUMO_MAX_CONCURRENT=0`
  built `Semaphore(0)` and hung every fan-out.
- **`@multi_instance`: `instance` is optional; the wrapper errors when
  neither `instance` nor `instances` is given** — pure fan-out calls failed
  "instance: Field required" (2026-07-27). WRITE tools resolved through
  `_resolve_targets` keep `instance` first in their literal signatures
  because required ID params follow it.
- **A tool that returns an error envelope counts as a failure in the fan-out
  envelope** (same in `multi_apply`) — an all-error fan-out used to report
  "succeeded: N, failed: 0".
- **Duplicate instance names are deduped order-preserving** — `"acme,acme"`
  would execute a WRITE twice while the name-keyed envelope showed one
  target.
- **Parent instances are excluded from `instances="all"`** — fleet
  operations target child orgs; the parent gets its own org-management
  tools.
- **The httpx logger is pinned to WARNING in `server.py`** — its INFO lines
  carried Logic App trigger URLs, including the SAS signature query parameter, into
  `server.log`.
- **`tests/tool_names_golden.json`** — the tool surface is a contract with
  every caller; renames and merges are a deliberate decision, regenerated
  with `scripts/update_tool_golden.py`.
- **Tool docstrings state the contract; explanations live in
  `resources/api_gotchas.md`** — descriptions are schema the model pays for
  on every turn. A 2026-10-10 pass moved ~4KB of essays out. Do not add
  "why" paragraphs to docstrings; add a pointer.

## Approval workflow (`approval.py`, `actions.py`, `tools/approval_tools.py`)

`CLAUDE.md` § Approval workflow is the current contract. The entries here are
the decisions that are easy to undo by accident.

- **202-then-poll, never hold the trigger POST open** — Azure App Service
  caps inbound HTTP at ~230s, so a human-paced decision returned 504 and
  the action was silently dropped as not-approved. `require_approval` POSTs
  once for the ack and polls the status endpoint until a terminal decision
  or timeout; timeout is `decision="timeout"` so the gate stays
  fail-closed.
- **`_decision_is_approved` requires `decision == "approve"` AND
  `approved is True` AND a matching `correlation_id`; the poll loop ignores
  foreign-correlation payloads** — execution once keyed on `approved` alone
  while polling keyed on `decision`, so a contradictory payload executed
  even unbypassable actions. The signal file's `approved` field is derived
  through the same check so a background watcher can never read
  `approved:true` for a refused execution. Requiring `correlation_id` is
  safe because both terminal decision writers in the workflow stamp it into
  the blob the status endpoint returns verbatim (verified 2026-08-27).
- **Pending approvals are not durable across restarts, and
  `check_approval_status` says so** — replaying stale approved destructive
  actions on startup would be worse. Deliberate.
- **The workflow runs as a task on the server loop, not a thread with a
  private loop** — the thread was a leftover of the hold-the-connection
  design; it cost a parallel HTTP path (`standalone_request`, unpooled
  clients) and kept per-tenant pacing and cookie isolation from applying to
  approved executions. `shutdown_approvals` yields once so a task created in
  the same tick enters its coroutine before the stop flag is set.
- **One card per fan-out (`multi_instance_write`); the retired
  `@with_approval` decorator must not return** — stacked under
  `@multi_instance` it sent N cards for one call. The rules tools fixed it
  by open-coding first; the same bug lurked in 27 other tools until the
  helper replaced both patterns. `tests/test_approval.py` holds the
  regression.
- **`confirm_with_user` is an enforcing gate, not a marker** — a call
  without `confirm_token` performs no write and returns a single-use token
  (10-min TTL) bound to a SHA-256 fingerprint of tool + arguments +
  resolved targets + registration revisions; the gate sits outside
  `@multi_instance` so one confirmation covers a batch. Credential-shaped
  argument values are redacted in the echo but still bound. Ported from a
  sibling project's review (2026-08-28).
- **`SUMO_MCP_APPROVAL_MODE` is the only switch; `auto` refuses the default
  registry; unknown values refuse to start** — it replaced two independent
  bypass env vars and an `allow_bypass` parameter with eleven call sites.
  Auto mode is an approver, not a skip: the same pipeline runs with
  `_auto_decide` standing in for the Teams click, so identity re-checks and
  signal files still happen. Refusing the default `~/.sumologic-mcp`
  registry is what makes a stray export unable to auto-approve against
  production tenants.
- **Signal files live in a private 0o700 subdir, written 0o600 via tmp +
  atomic replace; `ensure_private_dir` rejects symlinks, non-directories,
  and foreign ownership** — a signal file can carry a minted access key's
  secret; a pre-planted symlink would redirect writes. The bash watcher
  must never see a half-written file. `sweep_stale_signals` runs at startup
  and also collects orphaned `.json.tmp`.
- **`check_approval_status` serves a minted access-key secret once and
  scrubs the in-memory entry.**
- **Prepared actions (`actions.py`)** — `tool_safe` captures a WRITE's
  arguments and resolved targets before the first preflight await; the
  HTTP client refuses mutations until the runner enables execution for that
  snapshot. See `docs/execution-and-runtime.md`.
- **TOCTOU identity: `capture_identities` (with `must_agree`) before the
  card, `verify_identity` immediately before each mutation,
  `vanished_is_noop` for deletes** — per-instance IDs are not portable, so a
  card showing only an ID is not reviewable and a fan-out whose ID names
  different objects on different targets must be refused. The legacy
  "probe the first target only, verify the rest at apply time, skip
  identity for single-instance" pattern could not catch a rename or swap
  while the card sat waiting. Every ID-addressed hard-tier write captures
  identity or sits in an explicit, staleness-checked exemption list in
  `tests/test_write_markers.py`.
- **`@identity_guard` for soft-tier ID fan-outs; `@fanout_requires` for
  collector-scoped creates** — collector IDs fanned across instances landed
  sources on unrelated collectors in other orgs. Fan-outs are driven by
  `collector_name`, resolved per target; `collector_id` with `instances=`
  is refused in confirmation phase one and again at execution. Name plus
  differing IDs partially executed (matching targets wrote, others failed),
  which is why the ID is forbidden outright rather than cross-checked.
- **`delete_collectors_batch` refuses IDs not on the card and caps
  `ids × instances` at `_BATCH_DELETE_MAX_LOOKUPS`** — the card has to stay
  reviewable.

## CSE rules (`tools/cse_rules.py`, `tools/cse_rule_creators.py`)

- **`update_rule` round-trips GET → `_normalize_rule_for_put` → PUT** — the
  rule update endpoint rejects partial payloads, and several GET-only
  fields produce 400 when sent back. The helper is the extension point for
  future GET/PUT shape mismatches.
- **`_to_window_enum` / `_WINDOW_ENUM_DURATIONS_MS` as the single source of
  truth for window sizes** — the API wants `windowSize` as an enum
  (`T60M`) or `windowSize="CUSTOM"` + `windowSizeMilliseconds`. A prior
  `windowSizeName` round-trip corrupted rules, and `create_chain_rule` sent
  `windowSize=<ms>` + `windowSizeName` and got "Expected type
  RuleWindowSizeEnum" on every call. The GET response returns the reverse of
  what POST accepts (raw ms plus a label), so never copy a payload shape
  from a GET.
- **`create_threshold_rule` always sends `description`, `countDistinct`,
  `version`** — all three are required; the tool could never succeed when
  they were conditional.
- **`_RULE_TYPE_TO_PATH` normalizes "templated match", "first seen", and
  separator variants; `templatedmatch` is a key** — a missing key was one of
  the original 12 review bugs.
- **`override_rule` pre-flight validates overridable fields on every target,
  not just the first** — sending `expression` on a templated match rule
  400s; one bulk override was Teams-approved twice and failed 38/38 both
  times before the check existed. `enabled` is not overridable (use
  `toggle_rule_enabled`).
- **`update_rule` refuses `ruleSource == "sumo"` before the card and
  re-checks per instance** — the update endpoint rejects built-in rules
  with a bare 400; `override_rule` / `toggle_rule_enabled` are the paths.
- **`_post_rule` raises on HTTP errors** so multi-instance envelopes count
  failures; it keeps `resp.text` because `raise_for_status` would drop the
  API's message.
- **Rule IDs are not portable across instances** — look up by name. The
  `MATCH-S*` built-ins are stable; user-created IDs depend on creation
  order.

## Tuning expressions (`tools/cse_rule_tuning.py`)

- **Responses carry the GET-verified object, not the POST/PUT body
  (`_verify_rule_bindings` returns `(warning, actual)`)** — the API returns
  `ruleIds=null` on create and update even when the binding persisted, so
  every success looked like an orphan. The POST body is only a fallback
  when the verification GET itself fails. Both create and update unpack the
  tuple; the update path once assigned the tuple to one variable and
  stringified it into the message.
- **Drift verify: sleep `drift_verify_delay_seconds` (default 30), re-fetch,
  and re-PUT the binding if `ruleIds` drifted to empty; bail when
  verification fails** — bindings have silently dropped after a successful
  write. The bail-out matters: an earlier version PUT an empty payload when
  the verify GET failed. Update never forwards null `ruleIds` and clears
  them when `is_global`.
- **Ghost name reservations on 400 "already exists"** — a partially failed
  create can reserve the name (and a sequential ID) without a visible
  object. The resolver probes gap IDs, finds the ghost by name, deletes it,
  and retries. Guards: requires a duplicate-name 400, refuses to act on a
  truncated listing, caps probes, surfaces non-404 probe failures in
  `gap_probe_errors` (an auth error or rate limit otherwise undercounted
  ghosts as confirmed gaps).
- **`TE_NAME_MAX_LEN = 100`, checked client-side before the POST** — the
  check runs inside the tool body, so it fires after the confirm-token
  round trip, not before it; a too-long name still costs one
  `confirmation_required` exchange. The API answers a longer name with an opaque 500 "An
  unknown error occurred" and writes nothing; 100 succeeds, 102 fails
  (isolated on a dev org 2026-10-15; punctuation ruled out).
- **`error_warrants_verification` read-back on 5xx / network drops** —
  create: found by name with matching expression is success (a same-named
  expression with different content is a reported collision; a truncated or
  failed listing is inconclusive, never "absent"); update: GET + field
  compare excluding `ruleIds`; delete: read-back expecting 404, and
  DELETE-404 is already-absent. Explicit 4xx validation errors never
  trigger a read-back. Shared with `users.py`.
- **`SUMOSEARCH-*` rule IDs cannot be bound** — signals from scheduled
  searches with a CSE signal notification are not CSE-managed rules; the
  API returns 400. Edit the scheduled search query instead.

## CSE list endpoints and the `q` DSL (`tools/cse_common.py`, `tools/cse_insights.py`, …)

- **`_filter_by_time` is client-side** — the signals/insights APIs silently
  ignore `created:>` / `created:<` in `q`. It compares aware UTC instants,
  not string prefixes: an absolute bound with a UTC offset was once compared
  as text and excluded items by digit order. Unparseable bounds raise;
  unparseable item timestamps are kept and logged, never dropped.
- **`_parse_q_clauses` with per-endpoint `_API_SAFE_Q_FIELDS_*` sets;
  everything else filtered client-side with normalized matching** — the API
  silently ignores most `field:value` clauses (only `status` and
  `severity` reliably work on insights), 400s on wrong-case field names,
  and parses an unquoted hyphen in a value as an operator
  (`ruleId:MATCH-S00150` returned 0). The case-insensitive lookup must
  compare against a lowercased set: comparing `field.lower()` against the
  mixed-case set let every camelCase field fall through to client-side
  filtering.
- **`_normalize_q_filter` returns an error when every token in `q` is an
  unknown field** — the alternative was silently fetching the unfiltered
  list.
- **A leading dash is captured as negation and forwarded as
  `-canonical:"value"`; a negated clause on a non-filterable field is a
  hard error, never a drop-with-warning** — dropping an exclusion silently
  widens the result. The field pattern once swallowed the dash into the
  name, so `-status:"closed"` became an unknown field and every call
  returned zero.
- **`CSE_PAGE_SIZE` defaults to 50. `list_signals` uses `/signals`.**
  `/signals` rejects `limit > 100` with 400.
  `/signals/all` is token-paginated while `paginate_cse` sends
  `offset`/`limit`. `sortBy`/`sortDir` are not supported there.
- **`paginate_cse` fetches page one for the total, then up to five pages in
  parallel** — a 1000-item fetch was ~20 serial requests.
- **`paginate_cse` treats missing or inconsistent totals as incomplete.**
  A missing total once caused the client to slice populated pages down to
  zero. Preserve usable rows within the caller's cap and carry the reason
  through `store_paginated`, including after local filtering. A malformed
  object array is an error. A partial list cannot establish which tuning
  expressions are missing, so skip gap probes and refuse ghost resolution.
  These are defensive checks for response drift, covered by synthetic tests.
- **Over-fetch multiplier `max(max_results * 5, 500)` when client-side
  filtering is active; `max_results` enforced after filtering; warn when
  the time window may exceed the fetch horizon** — see `KNOWN_ISSUES.md`
  for the horizon warning's remaining false positive.
- **Signals sorted `created` DESC**; insight assignee takes the login
  email, not a user ID; insight IDs are UUIDs, not `readableId`
  (`api_gotchas.md` § Insight assignee).
- **`_severity_error` and the `entity_type` underscore-prefix check** —
  severity is validated against LOW/MEDIUM/HIGH/CRITICAL client-side, and
  an entity type without the `_` prefix produces a JSON needle that
  silently matches nothing.
- **`add_insight_comment` rejects empty comments client-side.**
- **`update_insight_status` validates status/resolution before consuming a
  card.**

## CSE search builders (`tools/cse_search.py`, `query_lint.py`)

- **Unsuppressed signals are `| where isEmpty(suppressedreasons)`, never
  `suppressedreasons = "[]"`; `group_by="suppressed"` derives the field via
  `if(isEmpty(suppressedreasons), "false", "true")`** — the list API's empty
  array serializes into the search index as an absent field, and string
  equality never matches a missing field; the old builder returned 0
  signals on every `include_suppressed=False` call. `suppressed` is a
  list-API object field with no index counterpart, and grouping by it
  triggers the malformed-predicate silent zero. Verified live on two
  instances (2026-07-15).
- **All field names lowercase in `sec_record_*` / `sec_signal` queries** —
  the CamelCase CSE schema form (`srcDevice_ip`) silently returns zero in
  log search.
- **MITRE matchers anchor on the full key prefix**
  (`_mitreAttackTactic:TA0001`) so `TA0001` does not match `TA00010`.
- **`extra_pipe` precedes the final `| limit` in every builder** — a
  `where` must narrow the full set and aggregations must see every row.
- **`query_records` docstrings use full partition names, not shorthand.**

## Log mappings (`tools/cse_log_mappings.py`)

- **`enabled` is routed through `PUT /log-mappings/{id}/enabled`, never
  included in the update body, and is tri-state (`None` = untouched)** —
  the PUT schema has no `enabled`; including it 400s with a truncated
  "Invalid values provided for parameter fields". The old default of
  `True` re-enabled deliberately disabled mappings on every edit. The POST
  schema does require `enabled`.
- **There is no null-stripping helper, and there should not be** — a
  `_strip_nulls()` was added on the theory that PUT rejected the nulls GET
  returns; empirical testing showed PUT accepts them. The 400s were the
  `enabled` bug above, which produces the identical truncated error. The
  module comment records this.
- **Built-in (`source=jask`) mappings are overridden by creating a `user`
  mapping and disabling the built-in, not by PUT** — the PUT succeeds, and
  Sumo may overwrite it on a content release. Labels show `name [source]`
  because a custom override shares the built-in's name.
- **Custom mapping IDs are per-instance UUIDs; built-in IDs are stable** —
  look up custom mappings by name or `eventIdPattern` per instance.
- **The update card carries the full replacement body**, not just the name
  (record type, GUID, vendor/product, pattern, fields, skipped values,
  entity behavior).

## Match lists and suppress lists (`tools/cse_match_lists.py`, `tools/cse_suppress_lists.py`)

- **`targetColumn` is validated against the API's set** (Hostname, FileHash,
  Url, SrcIp, DstIp, Domain, Username, Ip, Asn, Isp, Org and the Src*/Dst*
  variants) — "Process", "Email", "Mac" were documented and all 400.
  Lists holding process / service / command-line content use `Hostname`;
  that is the convention the built-in rules expect. `targetColumn` is a
  typed classifier: `Hostname` matches hostname-class fields, not arbitrary
  string fields.
- **Items are added in chunks of 100 with per-batch error reporting**
  instead of failing wholesale.
- **`default_ttl` is a `None` sentinel on `update_match_list`** — the
  previous default wiped the list TTL on unrelated updates.
- **Custom match-list columns have their own CRUD tools** — the built-in
  column set does not cover geo-enrichment fields the OOTB lists need; the
  UI uses custom columns under the hood.
- **The Username column also matches target-user fields** — use an
  actor-scoped tuning expression when only the actor should match.

## Collectors and sources (`tools/collectors.py`, `tools/tokens.py`, `tools/parsers.py`)

- **Local source creation defaults `cutoffTimestamp` to now;
  `collect_historical=true` opts in** — otherwise a new source backfills
  everything on the host.
- **`create_active_directory_source` always sets `_siemDataType=Inventory`**
  — the collector auto-sets `_siemforward`/vendor/product/format but not
  `_siemDataType`, and without it the inventory never reaches CSE.
- **`message_per_request=true` forces `multilineProcessingEnabled=false`;
  an explicitly conflicting pair is a client-side error** — the API
  defaults multiline on and rejects the pair, so the documented parameter
  was unusable; a webhook sender posting one pretty-printed JSON event per
  request had every line indexed as its own message.
- **`_parse_processing_rules` validates structure, rejects names over 32
  characters, and rejects non-RE2 constructs (lookahead, backreferences)**
  — the Collector API stores an invalid regex without error and the
  collector then never matches it, with no health event (verified
  2026-07-29). Regexes must be authored against the raw index: CSE
  flattens and reorders record `_raw`, so a rule written from record
  samples matches zero wire messages, which presents identically to "the
  collector ignores the rule". `api_gotchas.md` § Collector Processing
  Rules.
- **`requestBody: ""` is stripped before PUT on Universal sources** — GET
  returns the empty string on GET-method sources but PUT rejects it
  (`minLength`), so every `update_source` against one 400'd.
- **`_COLLECTOR_TYPE_FILTERS` validates `collector_type` client-side** — the
  upstream API ignores unknown `filter` values and returns the full set, so
  a typo must not silently un-filter.
- **`list_installation_tokens` strips `encodedTokenAndUrl`** — a fleet-wide
  listing otherwise mirrors every org's collector-registration credential
  to disk.
- **`create_parser` types are `ParsersLibraryParser` /
  `ParsersLibraryFolder`** — the `...ExportItem` forms exist nowhere in the
  spec; validated client-side.
- **`update_parser` always sends `localStanzas`, defaulting to the existing
  value; a single space clears it** — for system parsers, `localStanzas`
  is the slot that survives platform updates; the empty-string-keeps-current
  sentinel matches `content`.
- **`_masked_secret_paths` refuses `update_source` on a C2C (Universal)
  source whose fetched config still carries a mask** — GET returns stored
  secrets as a run of asterisks (`********`), and `update_source` builds
  its PUT body from that GET, so without the guard any update to a C2C
  source overwrote the real secret with the mask and broke auth. A string
  of four or more asterisks and nothing else counts as a mask; shorter
  runs and globs like `*.log` do not. C2C sources are changed by delete
  and recreate, or in the UI. See `api_gotchas.md` § C2C.
- **Collector upgrade and the `create_*_source` tools fan out by
  `collector_name`** — see `@fanout_requires` under Approval workflow.

## Monitors, dashboards, scheduled content (`tools/monitors.py`, `tools/dashboards.py`, `tools/scheduled_searches.py`, `tools/scheduled_views.py`, `tools/partitions.py`, `content_jobs.py`)

- **Monitors are `/v1/monitors`** — the documented flat `/v2/monitors` API
  does not exist; the real API is a tree walk.
- **`update_monitor` remaps `*Response` → `*Update` and strips read-only
  fields before PUT, but does not strip `permissions`** — the type
  discriminator differs between GET and PUT, and stripping permissions was
  one of the original review bugs.
- **`get_triggered_monitors` handles `status` as a list of strings.**
- **`_walk_monitor_tree` and `_walk_folder` disclose depth limits.**
  A skipped subtree can hide every firing monitor or library dashboard.
  Keep visited items and carry the warning through both monitor tools.
  A missing monitor children array cannot establish that a folder is empty.
- **`_layout_key_mismatch` validates keys before sorting differences.**
  An absent key alongside a string made the diagnostic itself raise a
  comparison error. Name the malformed layout entry instead.
- **`create_dashboard` sends the mandatory v2 dashboard-level `timeRange`;
  `_layout_key_mismatch` is refused on create and on updates that touch
  panels or layout** — every create 400'd without `timeRange`, and
  unmatched panels silently do not render.
- **`_normalize_boundary_blanks` nulls a present-but-blank
  `timeRange.to.relativeTime` before any GET-modify-PUT** — legacy
  dashboards carry `""` there; GET returns it and PUT/POST reject the
  identical body with an opaque 500. Hit on 13 of 37 fleet dashboards
  (2026-09-02). The fix-up is reported in the response message.
- **`create_webhook_connection` sends `type: "WebhookDefinition"` with
  `headers` and `customHeaders` as `[{name, value}]` arrays** — GET returns
  `WebhookConnection`, which POST rejects with a misleading subtype error.
- **`update_scheduled_search` imports first, then deletes; re-imports into
  the original parent folder with overwrite; refuses when the parent cannot
  be resolved** — delete-then-import lost the search on a failed reimport;
  the personal-folder fallback imported a copy that could not overwrite the
  original, leaving the old schedule firing beside the new one while
  reporting success. The earlier tests passed only because their route
  fake sent the lookup down that path.
- **`enabled=False` drops `searchSchedule`; `enabled=True` errors when no
  schedule is stored; schedule-only knobs are rejected with
  `enabled=False`** — the content-sync API has no "disabled" flag and
  cannot rehydrate cron and notification config after a drop.
- **Bounded relative windows (`-20m..-5m`) produce a two-sided
  `parseableTimeRange`; `displayableTimeRange` keeps only the single
  relative `from`** — the import API rejects bounded strings in the
  displayable field. The bounded form exists to absorb C2C ingestion lag.
- **`notification_type` is validated; email requires recipients, webhook
  requires `webhook_id`** — unknown values fell through to an email
  notification with an empty recipient list.
- **Quartz cron is validated up front (6–7 fields, `?` in exactly one day
  field)** — the import job reports a bad expression only asynchronously.
- **A CSE signal notification whose query lacks `normalizedseverity`,
  `stage`, or an entity field gets a warning, not a refusal** — such a
  schedule is accepted, runs, and generates no signals; the check is a text
  heuristic.
- **`content_jobs.wait_for_content_job` is the single poller for export,
  import, and virtual-folder listings; it synthesizes a `Timeout` status so
  callers branch on status alone** — five copies drifted; one treated
  `PartialSuccess` as still running.
- **Scheduled views: `update` and `disable` are hard-tier with identity
  capture** — retention reductions delete view data; disable is permanent
  and burns the index name. `query`, `startTime`, `indexName` are immutable.
- **`update_partition` sends only fields the caller supplied, plus
  `reduceRetentionPeriodImmediately`** — `isIncludedInDefaultSearch` is
  rejected on non-Flex partitions (it is fixed by tier: create persists
  true, update rejects false, and `create_partition` reads back and warns
  when it did not persist). `reduceRetentionPeriodImmediately` was removed
  once and re-added because retention reductions 400 without it.
- **`create_partition` warns on any non-Continuous tier** — only Continuous
  data forwards to Cloud SIEM; routing `_siemforward=true` data into a
  frequent or infrequent partition silently stops record flow with no
  error and no failure records (caused a multi-day detection gap,
  2026-08-29). Decommissioning restores forwarding; retained data stays
  searchable until retention expires.
- **Overlapping partition routing expressions store and bill a message in
  every matching partition** (verified 2026-10-08).
- **`list_dashboards` walks Admin Recommended and Global via the content
  folder API and surfaces per-source errors** — partial fleets were silently
  returned; library entries must not masquerade content IDs as dashboard
  IDs.

## Users and service accounts (`tools/users.py`, `tools/service_accounts.py`)

- **Write errors that do not prove rejection are reconciled against a
  read-back (`verified_after_error`)** — DELETE `/v1/users/{id}` has
  returned an opaque 400 `um1:unknown_error` on 24 of 36 instances with
  every deletion applied (2026-07-16), and PUT has returned 500 with the
  update applied. Taking those at face value produced false
  partial-failure reports and retries against already-deleted users.
  Explicit 4xx validation errors are never verified. An exception with an
  empty `str()` (`httpx.ReadTimeout('')`) used to count as success in these
  closures.
- **DELETE 404 is already-absent, confirmed by read-back** — a retry after a
  spurious error should succeed.
- **`delete_user` rejects raw user IDs as `transfer_to` on multi-instance
  deletes** — IDs are instance-specific; content could transfer to the
  wrong person.
- **`update_user` PUTs only the four writable fields.**
- **Role assignments are resolved with `GET /v2/roles/{id}` and compared
  across targets before the card** — v1 does not expose per-product filters
  and view restrictions; a failed role GET is a precondition failure, never
  an ambiguous write to reconcile.
- **Service accounts are single-instance by design and hard-tier** — a
  secret-returning mint must never fan across tenants.
  `delete_service_account` re-verifies name and email before the DELETE; a
  vanished account is a reported no-op. The access-key response carries the
  access ID as `id` (fallback `accessId`).

## Live tail (`tools/livetail.py`)

- **`live_tail` omits filter text from its cache label and info log.**
  Labels feed cache IDs, filenames, catalog entries and log lines.
  Filename escaping leaves hostnames and other filter values recognizable.
  Keep the filter in the request and the direct response.
- **`/latest/{offset}` is inclusive and `currentOffset` is the last
  returned message's offset, so the +1 advance is correct** — the fallback
  when `currentOffset` is absent uses the last message's own offset rather
  than blindly advancing, which re-fetched the whole batch. A falsy
  `currentOffset=0` must not be treated as missing. `tail_messages=0`
  returns none.

## Resources (`src/sumologic_mcp/resources/`)

- **Claims about index serialization are dated and live-verified** — an
  unverified confident claim in `cloud_siem.md` is how the
  `suppressedreasons = "[]"` bug got into the builder.
- **`limitations.md` strikes through rows the tool surface has since
  covered rather than deleting them** — the model otherwise re-learns the
  limitation from older context.
- **Example identifiers are placeholders** (`acme-prod`, `user@example.com`,
  RFC 1918 addresses). Tenant names, ticket numbers, and people do not
  appear anywhere in the tree.

## Tests (`tests/`)

- **`conftest.py` points `SUMO_MCP_CONFIG_DIR` and `SUMO_MCP_CACHE_DIR` at
  a throwaway directory before any `sumologic_mcp` import** — the suite
  once loaded live credentials, appended to the real `server.log`, and
  swept the real mirror/signal/jobs directories.
- **The autouse approval-mode pin imports the server first** —
  `create_server()` parses the mode once at import; a test that imported
  the server after the pin had its auto-mode pin overwritten with enforce,
  an order-dependent failure visible only when one file ran alone.
- **Sweep tests are the enforcement layer** — `test_strict_args.py` (every
  tool forbids extras), `test_write_markers.py` (marker/decorator agreement,
  guard tier, decorator order, identity capture or explicit exemption),
  `test_identity_guard_fanout.py` (every `*_id`/`*_ids` parameter has its
  own guard or prohibition), `test_smoke.py` (golden tool list, FastMCP
  internals). A new write tool that fails one of these is the sweep working.
