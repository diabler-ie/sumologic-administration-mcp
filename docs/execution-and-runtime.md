# Execution and runtime contracts

This refactor keeps Sumo payload construction, identity lookup helpers, and
retry rules. It centralizes the boundaries they share: target binding, review
metadata, execution claims, and process ownership.

## Write flow

1. `tool_safe` captures the tool's full arguments and resolves its instance set
   before the first preflight await. Each `TargetSnapshot` contains a frozen
   `Instance` and an opaque registry revision. Credentials never appear in the
   public target preview.
2. The tool performs its domain preflight. `PreparedAction` freezes the derived
   review metadata, complete original arguments, target bindings, policy, and
   expiry. Its fingerprint includes unredacted values, while its public JSON
   recursively redacts credential fields and signed query values.
3. Soft confirmation binds a single-use token to that fingerprint. The second
   call prepares again and must match. Teams approval retains the prepared
   action across a background task on the server's event loop and waits for
   a consistent decision with the correct correlation ID. Both gate adapters
   use `ActionRunner`, including auto mode.
4. The runner claims execution once, checks expiry and all registrations, then
   enables HTTP mutation in a context variable. Domain adapters recheck object
   identities/baselines and construct Sumo requests. Each request validates its
   target again and uses the captured credentials, without another alias lookup.
   A request outside the prepared target set is refused.

Registration candidates are validated before publication. Commit checks that
the previous registration is still current, publishes and persists under a
lock, and rolls back on persistence failure. Removal is also atomic within the
process. Any remove/re-add or successful replacement changes the revision,
even if the credentials happen to be the same. Pending writes then require
fresh approval; automatic same-tenant credential rotation is intentionally not
inferred from an alias.

User updates/deletes reject contradictory selectors and compare the approved
email with a fresh GET immediately before mutation. Parser update/delete/lock/
unlock capture name, full path, type, and version on every target and recheck
them. Parser update review data includes content, local stanzas, description,
name, and type. Existing optimistic version checks and Sumo PUT workarounds
remain in the adapter.

User creates and explicit role changes resolve every supplied role ID using
`GET /v2/roles/{id}`. Each ID must have the same name, capability set,
logAnalyticsFilter, auditDataFilter, securityDataFilter, selectionType, and
selectedViews across the instances that will receive the assignment. Missing,
unreadable, or incomplete definitions refuse the whole submission. The v2
endpoint is required because v1's filterPredicate does not expose the complete
product/view restrictions. No fallback infers permissions from missing fields.

The approval card shows the common verified definitions alongside the target
list. Frozen role snapshots are compared again on each target before its write,
including in auto mode. Capability and view ordering, duplicate
set members, descriptions, user membership, and timestamps do not affect the
comparison; filter strings are compared exactly. A post-approval mismatch or
lookup failure blocks that target and is reported in the existing per-instance
failure result; other unchanged targets can succeed. A role lookup failure
never enters user-write error reconciliation because no mutation was attempted.
Updates that omit role_ids retain the current roles without making role reads.

## Process lifecycle and state

Imports construct tool definitions only. The FastMCP lifespan configures logs,
loads registrations, runs retention/recovery, and owns shutdown. Approval
workers are cancelled on shutdown and write an abandoned result; completed
approval decisions are never replayed after restart. Shared main-loop HTTP
clients close after searches and workers settle.

`StatePaths` places jobs and approval signals beneath `SUMO_MCP_CONFIG_DIR`.
The cache mirror retains its existing `SUMO_MCP_CACHE_DIR` override. New status
and signal files are private and atomically replaced. Returned shell watcher
commands quote paths, including roots containing spaces.

The search manager holds an OS lock on a unique `jobs/owners/<uuid>.lock` file.
Status files record this owner and a hash of the original endpoint and
credentials. Sweepers must acquire the released lock, reread status under it,
and settle a running file before collecting orphan cleanup work. This protects
other live servers and prevents duplicate recovery claims. Cleanup only sends
a DELETE when the current registration matches the persisted binding. Relative
time bounds are resolved together when the handle is created and passed as
fixed wall-clock values with the original timezone to every queued sub-job.

## Limits and migration

- Runtime registries, caches, and managers remain process singletons; the
  factory does not provide independent concurrent runtimes in one interpreter.
  Registry persistence is atomic per process, not a cross-process merge system.
- A fleet operation is not a transaction. Some targets can succeed before a
  later target changes or fails. There is no automatic rollback or retry of an
  ambiguous mutation. Existing Sumo-specific read-back verification remains.
- Rechecking an object cannot eliminate the final GET-to-write race unless the
  Sumo endpoint supports conditional writes. Parser updates retain their
  version precondition; deletes have only the immediate identity recheck.
- The runner controls the common HTTP clients, not arbitrary Python code. Tool
  adapters remain trusted code and must preserve domain checks, put mutations
  behind a gate, and avoid constructing independent mutation clients.
- Requests are paced per access key (`SUMO_MCP_REQUESTS_PER_SECOND`,
  `SUMO_MCP_MAX_IN_FLIGHT`) on top of the reactive 429 retry, so a fan-out,
  concurrent CSE pages and search-job polling share one local budget.
  Sumo's upstream rate limit is per user, while its concurrency limit is
  per key; multiple keys for the same user and other processes still share
  that user's rate allowance. Approval execution and background searches run
  as tasks on the server's one event loop, so they share that allowance
  (and the connection pools) with interactive calls.
- Legacy running search files lack reliable ownership evidence and are left
  untouched. Their remote jobs are never adopted for deletion. Old approval
  signals in the OS-temp directory are also left untouched; new signals use
  the configured `signals/` directory.
- Lock files are retained to avoid unlinking an inode another process has
  locked. They are tiny but accumulate across restarts. A killed server's
  pending approval is not replayed; its old watcher may need to be stopped.
- Local validation uses synthetic registrations and HTTPX MockTransport. It
  does not establish live Sumo response behavior or Teams card size/rendering
  limits for large parser bodies. Failed approval delivery executes no write.

Regression coverage lives in `test_prepared_actions.py`,
`test_runtime_ownership.py`, and `test_role_assignments.py`, alongside the
existing API-specific tests and the 184-tool golden surface check.
