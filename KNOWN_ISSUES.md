# Known issues

Open defects and feature gaps observed in real use, in rough priority order.
Each entry names the tool, what happens, and the intended fix. Entries leave
this file when the fix lands; if the fix encodes a constraint worth
remembering, it gets an entry in `docs/decisions.md` on the way out.
Reproduction details that identify a tenant or a ticket are deliberately not
kept here.

## Silent wrong answers

- **`query_signals` `group_by="stage"`** — the index field is `attackstage`;
  `stage` makes the backend reject the job out of band ("Field stage not
  found") and the search "completes" with 0 bytes scanned. The docstring and
  the record-schema reference both still list `stage`. Fix: alias `stage` →
  `attackstage` in the group_by normalizer (which already special-cases
  `suppressed`, `entity_value`, `entity_type`) and correct the docs.
- **`list_log_mappings` `q` vendor/product semantics** — `vendor:"X"` and
  `product:"Y"` match the **catalog** entry behind each mapping's
  `productGuid`, not the vendor/product the mapping declares in
  `structuredInputs` (the values the parser actually emits). Searching with
  the declared spelling returns 0 items with no warning; the catalog spelling
  can differ ("Check Point" vs `CheckPoint`). Fix: say so in the docstring,
  and on 0 results suggest `list_log_mapping_vendors_and_products` for the
  catalog spelling (or filter both sides client-side).
- **CSE zero-scan warning** (`run_search`, `run_aggregation`, `query_*`) —
  two gaps: (a) it fires on a genuinely empty time range when the query has
  no predicate beyond `_index=`, blaming a malformed predicate that does not
  exist; it should name "no data blocks in the requested range" as a cause
  (and downgrade when there is nothing to malform), suggesting a wider bare
  `_index=<x> | count` as the cheap disambiguation. (b) The known-shapes list
  omits `%"fields.X"` inside `count by`, which zero-scans the whole query on
  CSE indexes even though the same reference works in `where`.
- **`list_insights` / `list_signals` fetch-horizon warning** — emitted
  whenever the newest-first raw fetch hit its limit before the time filter,
  even when the oldest fetched item predates `from_time` (the window was
  fully covered). Fix: compare the oldest fetched `created` with
  `from_time` and warn only when the horizon truncates the window; report
  `horizon_oldest_created` so the caller can judge.
- **`update_rule` description key** — the docstring recommends
  `"description"`, but templated (and aggregation) rules take
  `descriptionExpression`; the wrong key makes the whole PUT fail with an
  opaque `HTTP 400: Invalid values provided for parameter "fields"`. Fix:
  per-type key validation (as `override_rule` does) or auto-map on the
  fetched `ruleType`; at minimum a docstring note.
- **`create_rule_tuning_expression` on a lagging read replica** — the POST
  succeeds (a retry says "already exists"), but the post-write verification
  GET can 404/500 for minutes and the tool reports DRIFT CHECK INCONCLUSIVE
  while echoing a locally synthesized `data` (an id without the
  `TUNING-EXPRESSION-` prefix, a non-API timestamp format). Fix: retry the
  verification GET with backoff before declaring it inconclusive, and never
  synthesize the echo — return the raw POST response.

## Feature gaps

- **No `move_content` tool** — `POST /v2/content/{id}/move?destinationFolderId=`
  exists (optional `isAdminMode` header) but is not wrapped; export → import
  → delete mints a new content ID and breaks existing links. Suggested:
  `move_content(instance, content_id, destination_folder_id, admin_mode=False)`
  as a soft-tier WRITE resolving `adminRecommended`/`global` like
  `list_folder`. Related: `list_dashboards` reports `contentId` but
  `get_dashboard` returns `contentId: null` for the same dashboard — move
  and permissions need it, so `get_dashboard` should surface it.
- **`list_folder(folder_id="global")`** — fails with "No folder ID in global
  result". The async job is started and polled correctly, but the Global
  folder is virtual: its result body is the listing of every user's personal
  folder (`children`) with no top-level `id` for the resolver to return.
  Fix: for `global`, return the job result's children directly instead of
  resolving to an id and listing it. Until then there is no way to audit
  other users' scheduled searches.
- **Universal / C2C sources** — `update_source` cannot change a Universal
  source's `config` (only `filters`, `category` and `name` reach it; a
  `fields=` update silently no-ops because C2C sources keep fields under
  `config.fields`), and there is no create tool for Universal sources at
  all. `update_source` now refuses to PUT when the fetched config still
  carries a masked secret, so the remaining gap is coverage, not safety.
  Suggested: `create_universal_source(schema_type, config_json)` and a
  `config_json` merge on `update_source`, both masking secrets in the
  echo.
- **Collection cutoffs on sources** — `update_source` has no
  `cutoff_timestamp`, so a historical backfill cannot be bounded through the
  server; `create_local_windows_event_log_source` lacks both
  `cutoff_timestamp` and `render_messages`.
- **Monitors** — `create_monitor` cannot set `notificationGroupFields`,
  `groupNotifications`, `evaluationDelay`, `timeZone` or `queryTimeType`, so
  every create needs a follow-up `update_monitor`; `update_monitor`'s PUT is
  rejected with HTTP 400 when `queryTimeType` is present (strip it from the
  merged GET body — it only round-trips harmlessly today), which blocks
  switching a monitor to receipt-time evaluation; and no tool creates
  monitor folders (`MonitorsLibraryFolder`), so fleet-standard monitors land
  at the library root wherever the folder does not already exist.
