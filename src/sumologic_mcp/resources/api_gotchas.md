# API Gotchas

Common quirks, pitfalls, and non-obvious behaviors of the Sumo Logic REST APIs. These are things that look like they should work one way but actually work another.

---

## Base URL and Region Routing

### The deployment code matters

```
https://api.{deployment}.sumologic.com/api/v1/
```

| Deployment | Base URL |
|---|---|
| US1 | `https://api.sumologic.com/api/v1/` (no subdomain needed) |
| US2 | `https://api.us2.sumologic.com/api/v1/` |
| EU | `https://api.eu.sumologic.com/api/v1/` |
| AU | `https://api.au.sumologic.com/api/v1/` |
| JP | `https://api.jp.sumologic.com/api/v1/` |
| CA | `https://api.ca.sumologic.com/api/v1/` |
| DE | `https://api.de.sumologic.com/api/v1/` |
| FED | `https://api.fed.sumologic.com/api/v1/` |
| IN | `https://api.in.sumologic.com/api/v1/` |

### 301 redirects are inconsistent

- Some endpoints return `301 Moved` with a `Location` header pointing to the correct regional URL
- Others return `404 Not Found` or `401 Unauthorized` when hitting the wrong region
- **The Search Job API** is the most forgiving -- it often works across regions because the job ID is globally resolvable
- **The Monitors API (v2)** is the least forgiving -- hitting the wrong region returns `404` with no redirect hint

**Rule:** Always configure the correct regional base URL upfront. Don't rely on redirects.

---

## Authentication

### Basic Auth vs Session Tokens

- **Basic Auth** (`Authorization: Basic <base64(accessId:accessKey)>`) works on every endpoint
- **Session tokens** (`Authorization: Bearer <token>`) require calling `POST /api/v1/sessions` first, which returns a token
- Session tokens expire after inactivity (typically 30 minutes)
- The Search Job API requires the **same credentials on every request** -- you cannot create a job with one set of credentials and poll it with another

### Access Key permissions

Not all access keys are equal. An access key's capabilities are determined by the role assigned when the key was created:

| Capability | Needed for |
|---|---|
| `View Collectors` | `GET /api/v1/collectors` |
| `Manage Collectors` | `POST/PUT/DELETE /api/v1/collectors` |
| `View Searches` | Creating and polling search jobs |
| `View Monitors` | `GET /api/v2/monitors` |
| `Manage Monitors` | `POST/PUT/DELETE /api/v2/monitors` |
| `CSE Admin` | CSE write operations (suppressions, rules, etc.) |

If you get `403 Forbidden` on an endpoint that should work, check the access key's role.

---

## API Versioning Inconsistencies

### Monitors is v2, everything else is v1

```
# Monitors
GET /api/v2/monitors

# Everything else
GET /api/v1/collectors
GET /api/v1/partitions
GET /api/v1/search/jobs

# CSE
GET /api/sec/v1/insights  # still v1, just under /sec/
```

The Monitors API was rewritten as v2 with a different response structure. Don't assume consistency.

---

## Response Structure Inconsistencies

### The double-nest pattern

Collector and Source responses wrap the actual object in an extra layer:

```json
// Collectors
{ "collectors": [{ "collector": { "id": ..., "name": ... } }] }

// Sources
{ "sources": [{ "source": { "id": ..., "name": ... } }] }

// Single collector/source
{ "collector": { "id": ..., "name": ... } }
```

Most other endpoints don't do this. Monitors use `data: []`, CSE uses `data: { objects: [] }`.

### CSE response envelope

CSE API responses use a consistent envelope:

```json
{
  "data": {
    "objects": [...],
    "total": 42
  }
}
```

Log Management API responses do NOT use this pattern. They use varying structures per endpoint.

### Pagination response fields differ

| API | Pagination indicator |
|---|---|
| Monitors (v2) | `next` field with full URL for next page |
| CSE | `data.total` -- calculate if more pages exist |
| Collectors | No indicator -- manage offset/limit manually |
| Search results | Offset-based with message/record count from job status |

---

## Rate Limiting

### Rate limit headers are not on all endpoints

- **Standard REST endpoints**: Return `X-Rate-Limit-Remaining` and `X-Rate-Limit-Limit` headers
- **Search Job API**: Does NOT consistently return these headers
- **CSE API**: Returns rate limit headers but the limit may differ from the standard 240/min

### 429 responses may not include `Retry-After`

Some endpoints return `429 Too Many Requests` without a `Retry-After` header. In this case, wait 2-5 seconds before retrying.

### Search job concurrency is separate from REST rate limits

The 240 requests/minute limit applies to REST calls. Search job concurrency (typically 4-200 depending on tier) is a separate limit. You can hit the search concurrency limit while still having REST rate limit capacity remaining.

---

## Search Job API

### Job IDs are not unique across time

A job ID like `IUUQI-DGH5I-TJ045` may be reused after the original job expires (8 hours). Don't cache job IDs long-term.

### The job must be polled on the same regional endpoint it was created on

A job created on `api.us2.sumologic.com` cannot be polled on `api.sumologic.com` (US1).

### `messages` vs `records`

- **`/messages` endpoint**: Returns raw log entries. Use for non-aggregate queries.
- **`/records` endpoint**: Returns aggregated results. Use for queries with `count by`, `sum by`, etc.
- Using the wrong endpoint returns a `400 Bad Request` with `no.records.not.an.aggregation.query` or the inverse error

### 20-30 second keep-alive

If you don't poll the job status or fetch results within 20-30 seconds, the job is automatically cancelled. Subsequent requests return `404`.

---

## CSE API

### Record field naming: dots vs underscores

- In CSE API responses: `srcDevice.ip`, `user.username` (dot notation)
- In log search results: `srcdevice_ip`, `user_username` (lowercase underscore notation)
- The CSE query language in search uses lowercase underscore notation
- This is a consistent difference -- not a bug

### Suppression filter expressions use CSE query syntax

The `signalFilterExpression` field in suppressions uses CSE's own query syntax, not Sumo Logic search syntax. These are different languages.

Example (CSE rules syntax — note dot notation for field names):
```
/* CSE rules syntax */
srcDevice.ip = '10.0.1.50' AND rule.name CONTAINS 'Vulnerability'
```

This is NOT valid Sumo Logic search syntax (which uses `| where` and lowercase underscore notation like `srcdevice_ip`).

### Insight assignee requires login email, not user ID

`PUT /sec/v1/insights/{id}/assignee` requires the user's Sumo Logic login email (e.g., `user@example.com`) as the `assignee.value`, not a user ID (e.g., `0000000000C44E6A`). Passing a user ID returns **400 Bad Request**.

```json
{"assignee": {"type": "USER", "value": "user@example.com"}}
```

Use `list_users` with an email filter to find the correct login email if you only have a display name or user ID.

### Insight IDs: UUID vs readableId

The numeric `readableId` (e.g., `869`) shown in the CSE UI is NOT accepted by API endpoints. All insight API calls require the full UUID (e.g., `def1cda8-bff1-38d6-9c18-4d48a3d72f0c`). Use `list_insights` to find the UUID for a given readableId.

---

## Monitors API (v2)

### The response nesting is deep

Monitor configuration is nested like this:
```
data[].content.triggers[].notifications[].notification
```

That's 5 levels deep before you reach the actual notification configuration.

### `filter=triggered` only returns currently-triggered monitors

It does NOT return monitors that triggered recently but are now resolved. For history, you need the trigger state endpoint.

### Muting is a separate endpoint, not a status field

You can't mute a monitor by setting `isEnabled: false`. That disables evaluation entirely. Muting (stopping notifications while still evaluating) requires:
```
PUT /api/v2/monitors/{monitorId}/mute
```

---

## Error Responses

### Error response format varies by API version

**v1 APIs:**
```json
{
  "id": "ILLEGAL_ARGUMENT",
  "code": 400,
  "message": "Invalid parameter: query"
}
```

**v2 APIs (Monitors):**
```json
{
  "errors": [
    {
      "code": "INVALID_REQUEST",
      "message": "Query is required"
    }
  ]
}
```

**CSE APIs:**
```json
{
  "errors": [
    {
      "status": "400",
      "title": "Bad Request",
      "detail": "Invalid attribute: status must be one of OPEN, IN_PROGRESS, RESOLVED, FALSE_POSITIVE"
    }
  ]
}
```

Don't assume a consistent error format across all APIs.

### 404 can mean different things

| Context | 404 means |
|---|---|
| Search job GET | Job expired (timed out, not polled in 20-30s) |
| Collector GET | Collector doesn't exist or was decommissioned |
| Monitor GET | Monitor doesn't exist or you lack permissions |
| CSE insight GET | Insight doesn't exist or was purged |
| Any endpoint on wrong region | May return 404 instead of 301 |

Always check the context before assuming "not found" means the resource never existed.

---

## Search Query Gotchas

### `!listmatches="*value*"` in the search scope silently fails

The `listMatches` field on CSE records is a **JSON array** (e.g., `["corporate_egress_ips","corporate_egress_ips:SrcIp"]`). The search scope negation syntax `!listmatches="*value*"` does NOT work for array fields — it silently matches nothing, so no records are excluded.

**WRONG** — silently passes all records through:
```
_index=sec_record* !listmatches="*corporate_egress_ips*"
| count
```

**CORRECT** — actually filters:
```
_index=sec_record*
| where !(listmatches contains "corporate_egress_ips")
| count
```

This applies to any array field, not just `listMatches`. The `!field="*value*"` scope syntax only works for scalar string fields.

**Note:** This gotcha is specific to log search queries. In CSE rule expressions (a different language), use `!array_contains(listMatches, 'corporate_egress_ips')` to exclude match list hits. See `sumo://reference/cse-rules-syntax` for details.

### Unknown functions "complete" with zero results — the error is out-of-band

A query using a function the backend doesn't recognize does NOT fail the search job. The job reaches `DONE GATHERING RESULTS` with 0 messages, 0 records, 0 bytes scanned — indistinguishable from "no data matched" unless you read `pendingErrors` in the job-status body (e.g. `No definition found for function toDate(Long). (520)`). Pending errors/warnings are reported once, then cleared on the next poll, so they must be accumulated across polls. Verified live 2026-08-26 with `toDate()` and a nonsense function name.

The MCP client now accumulates `pendingErrors`/`pendingWarnings` and returns an error (zero results) or a warning (partial results) — but the same query pasted into the Sumo UI or run via raw API will still look like an empty result set with a small error indicator only.

Related specifics, all verified live 2026-08-26:

- **`toDate()` does not exist.** For a post-aggregation timestamp (e.g. `min(_messagetime) as start_ms` — which returns a *double* in scientific notation), the working idiom is `formatDate(fromMillis(toLong(start_ms)), "yyyy-MM-dd HH:mm")`.
- **`least_recent`/`most_recent` require the prefix form `withtime <field>`** (producing `<field>_withtime`), not `<field> withtime` — the postfix form is a parse error (`Unexpected token 'w'`). Mixing `least_recent(x_withtime)` with `min(...)` in one aggregation works fine.

### `substring()` past the end of a field silently drops the row

`substring(field, start, end)` where the field is shorter than the indices produces a null, and (per the null-aggregate rule above) the row silently vanishes from message counts and every aggregate — with NO `pendingError` or warning anywhere, even in the raw job status (verified live 2026-08-26). A wrong index pair can quietly reduce thousands of rows to a handful. Guard with `| where length(field) >= <end>` first, or verify index bounds against a sample value before aggregating.

---

## Content Import API (Scheduled Searches)

### Cron expressions are Quartz format, not unix

The Content Import API uses **Quartz cron** (6-7 fields), not the standard unix 5-field cron. The fields are: `seconds minutes hours day-of-month month day-of-week [year]`.

```
# Unix (WRONG -- will return "Invalid cron schedule expression")
*/15 * * * *

# Quartz (CORRECT)
0 */15 * * * ? *
```

Day-of-week uses `?` when day-of-month is specified, and vice versa. Both cannot be `*` simultaneously.

The import job only reports "Invalid cron schedule expression" asynchronously
(via status polling, after the POST). `create_scheduled_search` and
`update_scheduled_search` check the field count and the `?` rule client-side
first and refuse with the corrected form.

### Import is async with a non-obvious polling path

Creating content via `/v2/content/folders/{folderId}/import` returns a job ID. The status must be polled at:

```
GET /v2/content/folders/{folderId}/import/{jobId}/status
```

Note the `/status` suffix -- polling without it returns `404 Not Found`, which is confusing because the import itself may have succeeded.

### Bounded time windows absorb ingestion lag

A scheduled search's window may end before "now": `-20m..-5m` runs every 15
minutes cover 15-minute slices ending 5 minutes ago, with no overlap. Use this
for feeds whose `_searchabletime` trails `_receipttime` — Cloud-to-Cloud
connectors routinely lag 2-3 minutes, so a `-15m` window run on the quarter
hour misses the newest events every time. `create_scheduled_search` and
`update_scheduled_search` take the bounded form in `time_range`
(`"-20m..now"` is a synonym for `"-20m"`).

### Script Action notifications need `enableActionSource=true` on the collector

A `script_action` notification targets a Script Action source on an Installed
Collector. The collector rejects script execution unless
`enableActionSource=true` is set in its `user.properties` file on disk —
`update_collector` cannot set it. Check before pointing a schedule at it.

### The `/v1/scheduledSearches` endpoint may not be available

On some deployments, `GET /v1/scheduledSearches` returns `404`. The Content Import API (`/v2/content/folders/{folderId}/import` with `SavedSearchWithScheduleSyncDefinition`) is the reliable way to create scheduled searches across all deployments.

### Scheduled search notification types

The `notification.taskType` field in `SavedSearchWithScheduleSyncDefinition` accepts these values:

| taskType | Use case |
|---|---|
| `CseSignalNotificationSyncDefinition` | Generate CSE signals directly (requires `recordType` field) |
| `WebhookSearchNotificationSyncDefinition` | POST to a webhook connection |
| `EmailSearchNotificationSyncDefinition` | Send email notification |
| `ServiceNowSearchNotificationSyncDefinition` | Create ServiceNow ticket |
| `SaveToViewNotificationSyncDefinition` | Save results to an index/view |
| `SaveToLookupNotificationSyncDefinition` | Save results to a lookup table |

### CSE Signal notification requires specific query output fields

When using `CseSignalNotificationSyncDefinition`, the search query must output:
- `normalizedseverity` — numeric 0-10
- `stage` — a MITRE ATT&CK tactic (e.g. "Initial Access", "Lateral Movement")
- At least one entity field: `user_username`, `srcDevice_ip`, `dstDevice_ip`, `srcDevice_hostname`, etc.

Field names must match CSE schema attribute names exactly. Use `as` aliases in the query to rename fields.

A schedule whose query lacks these is accepted, runs on time, and produces no
signals — no error anywhere. `create_scheduled_search` (and
`update_scheduled_search` when `query` changes on a CSE-signal schedule) scans
the query text for `normalizedseverity`, `stage`, and an entity field name and
returns a `warning` when any is absent. Textual heuristic only: fields produced
by a lookup or view are invisible to it, so it warns rather than refuses.

---

## Parser Library API

### System folders are read-only via the API

The `/Parsers/System` folder and all its subfolders are protected. Attempts to create, copy, or import parsers into System folders will fail:

- `create_parser` with a System folder parent → **400 Bad Request**
- `copy_parser` from a System parser → **403 Forbidden** (requires ManageParsers capability that API keys typically lack)
- `import_parser` targeting a System subfolder → **403 Forbidden**

**Workaround:** Use `import_parser` targeting the **root** `/Parsers` folder. Include a nested folder structure in the import payload so the parser lands under `/Parsers/Custom/`:

```json
{
  "type": "FolderSyncDefinition",
  "name": "Custom",
  "children": [{
    "type": "ParsersLibraryParserExportV2",
    "name": "My Parser",
    "stanzas": ["[parser]\nTRANSFORM=..."]
  }]
}
```

If `/Parsers/Custom` already exists, the import merges into it. The parser type must be `ParsersLibraryParserExportV2` with `stanzas` as an array of strings (one per stanza section).

### Parser content format

The `stanzas` field is an **array of strings**, not a single string. Each stanza section (`[dependencies]`, `[parser]`, `[transform:Name]`) is a separate array element:

```json
"stanzas": [
  "[dependencies]\nINCLUDE:/Parsers/System/Shared/Syslog Headers=true",
  "[parser]\nTRANSFORM=Possible_Syslog_Header\nMAPPER:vendor = MyVendor\nMAPPER:product = MyProduct\nMAPPER:event_id = {{EVENT_TYPE}}",
  "[transform:My Transform]\nREGEX=(?P<FIELD>pattern)\nREPEAT_MATCH=true"
]
```

---

## Log Mapping API

### `productGuid` must reference an existing vendor/product

When creating a log mapping via `POST /sec/v1/log-mappings`, the `productGuid` field must match an existing GUID in the system. Using a random or made-up UUID returns **400 Bad Request** with `"productGuid not found"`.

There is no API to create new vendor/product entries. To find a valid GUID:

1. List existing log mappings for the same vendor: `list_log_mappings` with a filter
2. Get the `productGuid` from one of them
3. Reuse it in your new log mapping

The API only validates that the GUID exists — it does not enforce that the GUID matches the vendor/product names in your log mapping. This means you can reuse any existing GUID as a reference.

### `skippedValues` must not contain empty strings

The `skippedValues` array in field mappings cannot include `""` (empty string). This returns **400 Bad Request** with `"must not contain empty strings"`. Use only non-empty sentinel values like `"-"` or `"null"`.

### `PUT /sec/v1/log-mappings/{id}` rejects `enabled` in the request body

The update PUT body schema does NOT include `enabled` as an allowed property. Sending it triggers **400 Bad Request** with this uniquely unhelpful response (note the truncation after the colon — the API does not say what is invalid):

```json
{"data": null, "errors": [{"message": "Invalid values provided for parameter \"fields\": ", "code": "BAD_REQUEST"}]}
```

To toggle enabled state, use the dedicated endpoint `PUT /sec/v1/log-mappings/{id}/enabled` (or the `toggle_log_mapping_enabled` MCP tool) with body `{"enabled": <bool>}`.

The `update_log_mapping` MCP tool now omits `enabled` from the main PUT body and issues a follow-up call to the `/enabled` endpoint to honor the caller's flag.

**History note:** an earlier version of this doc claimed the API rejected null-valued field properties in PUT bodies, and the MCP carried a `_strip_nulls` helper to scrub them. Empirically the API accepts the nulls fine — that gotcha was a misattribution of the `enabled` 400 above (both produce the identical truncated error message). The `_strip_nulls` helper has been removed.

### POST `/sec/v1/log-mappings` requires `enabled` in the body

The CREATE endpoint's schema DOES include `enabled` and lists it as `required`. Don't omit it on POST.

### Log mapping `fields` use CSE schema names

Field `name` values must exactly match CSE Schema v3 field names (e.g., `user_username`, `srcDevice_ip`, `normalizedAction`). The `value` references the parsed field name from the parser output (e.g., the named capture group from the parser's regex).

### Log mapping IDs are NOT portable across instances (custom only)

Log mapping IDs behave differently depending on their source:

- **Built-in mappings** (`source: "jask"`): IDs ARE consistent across all instances. The same built-in mapping has the same UUID everywhere because Sumo ships them as part of the CSE product. Product GUIDs (`productGuid`) are also consistent.
- **Custom mappings** (`source: "user"`): IDs are NOT consistent. Each instance generates a unique UUID when a mapping is created via API. The same custom mapping created on 38 instances will have 38 different IDs.

**Impact on multi-instance operations:** You cannot use a custom mapping ID from one instance to look up the same mapping on another. When performing fleet-wide operations on custom mappings (delete, update, toggle), look up by `name` or `eventIdPattern` on each instance, not by ID.

```python
# WRONG — will 404 on other instances
delete_log_mapping(instance="acme-prod", log_mapping_id="f38f5182-...")  # acme-dev's ID

# CORRECT — list all, filter by name, get per-instance ID
list_log_mappings(instance="acme-prod")  # → cache_id
query_cached(cache_id, fields="id,name,source", filter='{"source": "user", "name": "My Mapping"}')
# Then delete using the acme-prod-specific ID
```

This also applies to rule IDs (see workflow rule #9 in the server instructions).

### Modifying built-in mappings — use override, not in-place update

Built-in mappings (`source: "jask"`) can be updated via `PUT /sec/v1/log-mappings/{id}` without error — the API accepts the change. But Sumo may overwrite the modification on platform/CSE content updates, silently reverting your fix.

The safe pattern is to **override, not modify**:

1. **Create a new custom mapping** (becomes `source: "user"`) with the same `vendor`, `product`, `eventIdPattern`, `recordType`, and `productGuid` as the built-in. Mirror all fields exactly, then change only what you need.
2. **Disable the built-in** with `toggle_log_mapping_enabled` (enabled=false). The custom one is now the sole matching enabled mapping for that eventIdPattern.

Why it works: CSE picks the enabled mapping that matches the event. With the built-in disabled, the custom one takes precedence.

Rollback is trivial — re-enable the built-in and disable/delete the custom mapping.

**Tip: prefer per-field `skippedValues` over global** when the change should only affect one CSE field. The mapping has a global `skippedValues` array (e.g., `[",", "-", "null"]`) and each field entry can have its own `skippedValues`. Setting the per-field one keeps the blast radius narrow — adding `"unknown"` to `user_username.skippedValues` lets it fall through to the next `alternateValues` entry without affecting other fields where "unknown" may be a meaningful placeholder (e.g., `sessionId`).

### The `q` parameter uses Sumo DSL, not free-text search

The `q` query parameter on `GET /sec/v1/log-mappings` uses Sumo's custom DSL with specific field names and operators. It does NOT support bare keyword search.

Supported fields: `created`, `createdBy`, `enabled`, `eventIdPattern`, `id`, `isCustom`, `isStructured`, `lastUpdated`, `lastUpdatedBy`, `logFormat`, `name`, `parentId`, `patternName`, `product`, `recordCount07D`, `recordCount24H`, `recordType`, `source`, `vendor`.

Examples:
```
q=name:"My Mapping"
q=source:"user"
q=vendor:"Microsoft"+product:"Defender Advanced Hunting"
q=eventIdPattern:"AdvancedHunting-DeviceEvents"
q=isCustom:true
```

Multiple parameters are concatenated with `+` (not `&` or spaces).

---

## Built-In CSE Rules — Three Separate Endpoints

Built-in rules (`ruleSource: "sumo"`) require different endpoints depending on what you're changing. Using the wrong one returns `400 Bad Request` with no helpful error message.

| What you want to do | Endpoint | Body |
|---|---|---|
| Update a **custom** rule (full payload) | `PUT /sec/v1/rules/{type}/{id}` | Full rule object |
| Override properties on a **built-in** rule | `PUT /sec/v1/rules/{type}/{id}/override` | `{"fields": {"score": 5}}` (partial) |
| Enable/disable **any** rule | `POST /sec/v1/rules/{id}/toggleEnabled` | `{"enabled": false}` |

### `enabled` is NOT an overridable field

The `/override` endpoint accepts `score`, `name`, `description`, `tags`, `entitySelectors`, `isPrototype`, `suppressionWindowSize`, `groupByFields`, `limit`, `windowSize`, and `summaryExpression`. It does **not** accept `enabled` — sending `{"fields": {"enabled": false}}` returns `400 Bad Request`. Use `/toggleEnabled` instead.

### The standard update endpoint rejects built-in rules entirely

`PUT /sec/v1/rules/{type}/{id}` with any payload — even a complete one that matches the current rule — returns `400 Bad Request` when `ruleSource` is `"sumo"`. This is not a validation error; the endpoint simply refuses to modify built-in rules.

`update_rule` GETs the rule on the first target before sending an approval
card and refuses built-ins client-side, pointing at `override_rule` /
`toggle_rule_enabled`; each per-instance apply re-checks `ruleSource` too.

---

## Rule Tuning Expressions

### Name longer than 100 characters → opaque HTTP 500 on POST (nothing written)

`POST /sec/v1/rule-tuning-expressions` returns `500 INTERNAL_SERVER_ERROR
"An unknown error occurred. [uuid]"` — not a 400 — when `name` exceeds 100
characters. Nothing is persisted (read-back confirms), so this is the
opposite of the "5xx that actually applied" flake below, and the error text
gives no hint. Observed 2026-09-03 (121-char name failed on 37/37 instances,
96-char sibling succeeded) and 2026-10-15 (102 chars failed twice, same
payload with a 100-char name succeeded; isolation test on a dev org ruled
out `#` and other punctuation in the expression and name as the cause).
Boundary: 100 OK, 102 fails, 101 untested.

`create_rule_tuning_expression` and `update_rule_tuning_expression` refuse
names over `TE_NAME_MAX_LEN` (100) client-side with a legible error before
the POST/PUT. On a uniform 500 across a fan-out, check name length first,
then description length, then the expression — do not just retry.

### `ruleIds` is null in create and update responses

When creating or updating a rule tuning expression, the response always returns `ruleIds: null` even when rule IDs were successfully bound. This is a cosmetic API bug -- the binding does take effect. Use `GET /sec/v1/rule-tuning-expressions/{id}` to confirm the `ruleIds` field is populated correctly.

### `ruleIds` binding drift after a successful write

A create or update can return success, an immediate GET can show the
`ruleIds` binding present, and a GET 30+ seconds later can show `ruleIds: []`
— the expression is then inert and suppresses nothing. The server defends
against this in `create_rule_tuning_expression` and
`update_rule_tuning_expression`: after the immediate verification it sleeps
`drift_verify_delay_seconds` (default 30), re-fetches, and issues a repairing
PUT if the binding drifted to empty (reported as `drift_repaired`); the tool's
latency grows by that delay. `drift_verify_delay_seconds=0` skips the delayed
check. `audit_rule_tuning_expressions` reports expressions already in the
inert state.

### PUT requires all fields (no partial updates)

The `PUT /sec/v1/rule-tuning-expressions/{id}` endpoint returns `400 Bad Request` if only a subset of fields is provided. Even if you only want to change one field, you must send all fields (`name`, `description`, `expression`, `isGlobal`, `ruleIds`, `exclude`, `enabled`) with their current values. Fetch the expression with GET first if you need the current values.

### `CONTAINS` operator may not be supported in all deployments

The tuning expression `expression` field uses CSE query syntax, but not all operators work consistently across deployments. Specifically:

- `CONTAINS` returns `400 Bad Request` on some orgs (e.g., `http_url_fqdn CONTAINS 'datadoghq.com'`)
- The same expression works on other orgs with no error

**Safe alternative:** Use `IN` with explicit values instead of `CONTAINS`:

```
# May fail with 400 on some deployments
http_url_fqdn CONTAINS 'datadoghq.com'

# Works everywhere
http_url_fqdn IN ('rum.browser-intake-datadoghq.com', 'browser-intake-datadoghq.com', 'rum-http-intake.logs.datadoghq.com')
```

When deploying tuning expressions across multiple orgs, prefer `IN` with explicit values for reliability.

---

## Dashboards API (v2)

### Dashboard-level `timeRange` is mandatory

`POST /v2/dashboards` rejects any request without a top-level `timeRange` with `400: timeRange must not be null` — panel-level time ranges do not substitute for it (verified live 2026-07-22). Minimal valid value:

```json
"timeRange": {
  "type": "BeginBoundedTimeRange",
  "from": {"type": "RelativeTimeRangeBoundary", "relativeTime": "-24h"}
}
```

### Panel layout is NOT part of the panel objects

v2 panels carry no position or size. Layout lives in a separate top-level `layout` object whose `layoutStructures` entries are keyed by panel `key`:

```json
"layout": {
  "layoutType": "Grid",
  "layoutStructures": [
    {"key": "my-panel", "structure": "{\"height\":6,\"width\":12,\"x\":0,\"y\":0}"}
  ]
}
```

Two traps (verified live 2026-07-22):

- `structure` is a **stringified** JSON object, not a nested object. The grid is 24 units wide.
- `visualSettings` on `SumoSearchPanel` is likewise a stringified JSON blob.

A panel whose key has no matching layout structure silently does not render — the API accepts the payload without complaint.

`create_dashboard` (via `_build_layout`) and `update_dashboard` (when `panels`
or `layout` is in the update) refuse any panel/layout key mismatch before the
write.

### GET output is not round-trip-safe: empty `to.relativeTime` 500s on write (verified 2026-09-02)

Legacy dashboards (observed on 13 of 37 fleet `Tactical v1` dashboards, all 2024-era installs) carry `timeRange.to: {"type": "RelativeTimeRangeBoundary", "relativeTime": ""}`. `GET /v2/dashboards/{id}` returns this and the UI renders it, but PUT of the same body — even byte-identical with no edits — fails with an opaque `500 internal.error` (no field named; the write does NOT apply). POST to create a copy fails identically.

Before any GET-modify-PUT round-trip, normalize: a `to` boundary whose `relativeTime` is `""` → `to: null` (same "until now" semantics; verified live — the identical body succeeds after normalization).

Related drift-checker trap: after a successful PUT, dashboard- and panel-level `coloringRules: []` come back as `null` on subsequent GETs (`coloringRules` is not in `DashboardRequest`, so it cannot be round-tripped). Treat `[]` ≡ `null` when comparing before/after state.

---

## Scheduled Views API

### Immutable after create; disable is forever

- `query`, `indexName`, and `startTime` can never be changed after creation. `PUT /v1/scheduledViews/{id}` accepts ONLY `dataForwardingId`, `retentionPeriod`, `reduceRetentionPeriodImmediately`, `timeZone`.
- There is no delete. `DELETE /v1/scheduledViews/{id}/disable` is permanent: the view cannot be re-enabled and the index name is burned forever — creating a new view with the same `indexName` fails (verified live 2026-07-22).

### Silent zero-row views

Two ways a view accepts your query and then indexes nothing, with no error anywhere (both verified live 2026-07-22):

- **Null aggregate input drops the message from the whole aggregation.** E.g. `toLong(bytes)` where some messages carry an empty `bytes` — those messages vanish from ALL aggregates in the row, not just the one column. A feed where the field is always empty yields a permanently empty view.
- **Search-excluded partitions are invisible to scheduled views.** Data routed to a partition with `isIncludedInDefaultSearch: false` never reaches the view, even when the view's scope expression matches it.

**Rule:** always run the view query as a plain search over a sample window before creating the view, and verify rows come back.

### Aggregate restrictions and the sum-of-counts pattern

If the view query aggregates, only `count`, `min`, `max`, `sum` are supported. No `avg`, percentiles, or `count_distinct` — compute those at query time over the view's rows instead (e.g. view ends in `count as events by _timeslice, <dims>` with a sub-day `timeslice`; dashboards re-aggregate with `| timeslice 1d | sum(events) by ...`). Non-aggregate (raw pass-through) view queries are also allowed.

### Backfill behavior

- Backfill pace observed at roughly 1 day of history per minute (2026-07-22, moderate-volume category); deep backfills scan raw data and consume scan budget accordingly.
- `totalMessageCount` in GET responses lags reality significantly during and after fill — a search against `_view=<indexName>` is the ground truth.
- Progress lives in `status` (`NOT_STARTED`/`FILLING`/`COMPLETE`/`FAILED`/`PAUSED`/`STOPPED`) and `filledRanges`.

---

## Cloud-to-Cloud (C2C) Sources via the Collector Management API

C2C sources (schemaRef-based, including the generic "Universal Connector") are
created with `POST /v1/collectors/{id}/sources` like any other source, but the
JSON shape and validator behavior have several traps (all verified live
2026-07-22 against a Universal Connector source).

### `sourceType` must be `"Universal"` — not the schemaRef type

The official Universal Connector docs show `"sourceType": "Universal Connector"`
in their example. That value routes the request into the classic-source
validator branch and fails with the baffling
`collectors.validation.fields.missing: Missing required field: 'properties'`.

```json
// WRONG (copied from the docs example) — 400 "Missing required field: 'properties'"
{"source": {"schemaRef": {"type": "Universal Connector"}, "sourceType": "Universal Connector", "config": {...}}}

// CORRECT — all C2C sources use sourceType "Universal"
{"source": {"schemaRef": {"type": "Universal Connector"}, "sourceType": "Universal", "config": {...}}}
```

### Universal Connector ContinuationToken pagination — real field names

The docs' reference section lists field names that the schema validator does
not accept. The working companion fields for
`"paginationType": "ContinuationToken"` are:

```json
"paginationType": "ContinuationToken",
"paginationContinuationTokenType": "body",            // REQUIRED. where to READ the token: "body" | "headers"
"paginationContinuationTokenJsonPath": "$.next_page", // JPath to the token when Type is "body"
"paginationContinuationTokenKey": "page",             // optional; request key that carries the token
"paginationContinuationTokenLocation": "parameters"   // optional; where to SEND it: "parameters" | "headers"
```

Only `paginationContinuationTokenType` is schema-required (verified by omitting
each field individually, 2026-07-23); Key/Location validate fine when omitted.
Also verified: `"PageBased"` is NOT an accepted `paginationType` enum value via
the API, even though the UI offers Page Based pagination — its error spew shows
one more enum rejection than a valid-type-with-missing-companions case and no
PageBased-specific required key.

When the companion fields are missing, the validator emits misleading oneOf
spew — `paginationType: ContinuationToken is not a valid enum value` repeated,
plus `required key [paginationLinkHeadersType] not found` — rather than naming
the actual missing ContinuationToken fields. The enum value itself is fine;
add the companions.

### The validator silently injects default window params

With `"progressType": "window"` (required) and no `progressWindowParams`, the
stored config gains an auto-injected default:

```json
"progressWindowParams": [
  {"paramName": "start", "paramValue": "{{ .WindowStartUTC \"yyyy-MM-ddTHH:mm:ssZ\" }}"},
  {"paramName": "end",   "paramValue": "{{ .WindowEndUTC \"yyyy-MM-ddTHH:mm:ssZ\" }}"}
]
```

These are appended to every poll as query parameters. Against an API that
rejects unknown parameters the source goes straight to
`Error / THIRD-PARTY-CONFIG` (e.g. `400: Unknown query parameter: 'end'`).
For endpoints that take no time-window parameters, pass
`"progressWindowParams": []` explicitly in the create body. The injected
default is visible in the stored config via GET — check there first when a
new Universal Connector source errors on its first poll.

### C2C source deletion is async — same-name recreate fails briefly

`DELETE` returns 200 immediately, but recreating a source with the same name
returns `collectors.validation.name.duplicate` for roughly 1-3 minutes
afterward. Wait and retry (same behavior as CSE match list deletion).

### Never round-trip a C2C config through GET → PUT

Secrets in C2C configs (`authKeyValue`, `api_secret`, `access_policy_key`,
etc.) come back masked as `********` in GET responses. A PUT that re-sends the
masked value overwrites the real secret and breaks the source's auth. To
change a C2C source created via API: delete and recreate with the full config
(or edit in the UI, which preserves stored secrets). `update_source` refuses
to PUT when the fetched config still contains a masked value, so an attempt
returns a legible error instead of silently breaking the source's auth.

---

## Collector Processing Rules (source `filters`)

### The regexp must be RE2-compliant — the API does not validate this

Processing-rule regexes run on the collector under RE2
(https://github.com/google/re2/wiki/Syntax). Lookaheads/lookbehinds
(`(?=`, `(?!`, `(?<=`, `(?<!`), backreferences (`\1`, `(?P=name)`), atomic
groups, and conditionals do not exist in RE2.

The Collector API stores a non-RE2 pattern **without any error** — the PUT
succeeds, GET echoes the rule back, no health event is raised on the source
or collector (verified live 2026-07-29: a lookahead-based Exclude rule was
accepted and persisted, and simply never filtered anything). The failure is
completely silent.

To AND several conditions in one Exclude rule, chain them in the order they
appear in the message: `(?s).*A.*B.*` — and if field order can vary, alternate
both orders with `|`. `update_source` rejects the known non-RE2 constructs
client-side.

### Other filter constraints

- The regex must match the **entire** message; wrap with `(?s).* ... .*`.
- `name` is capped at 32 chars (longer fails with an opaque API error).
- The `filters` array is **full-replacement** on update: fetch current rules
  first (`list_sources`) and re-send them along with any addition.

### Verifying a new Exclude rule took effect

Do NOT verify against CSE `sec_record_*` counts: CSE indexing lags several
minutes and back-fills, so recent per-minute buckets under-count and then
fill in on re-query — which looks exactly like "the filter briefly worked,
then stopped" or "the filter isn't working" (observed live 2026-07-29).

Verify at the ingest layer instead, bucketed by receipt time:

```
_sourceCategory=<category> <distinctive terms>
| formatDate(fromMillis(_receipttime), "HH:mm") as rmin
| count by rmin, _collector | sort by rmin
```

Arrivals stop within a few minutes of the collector picking up the config.
Trust only buckets at least 3-4 minutes old.

### Write the regex against the RAW message — NEVER against CSE record `_raw`

CSE rewrites `_raw` on its records: nested JSON from the collector is
**flattened to dotted keys** before the record copy is stored. The same 4769
event exists in two shapes (both observed live 2026-07-29):

```
# Wire / raw index (_sourceCategory=...) — what processing rules evaluate:
{"TimeCreated":"...","EventID":"4769",...,"EventData":{"ServiceName":"svc_x",
 "TargetUserName":"svc_x@REALM",...},"Message":"..."}

# CSE record (_index=sec_record_*) `_raw` — flattened, reordered:
{"Task":"14337",...,"EventData.ServiceName":"svc_x",...,
 "EventData.TargetUserName":"svc_x@REALM","EventID":"4769",...}
```

A processing-rule regex built from record `_raw` (dotted keys, record field
order) will compile fine, validate fine against your samples, and match
**zero** wire messages — an invisible failure that presents identically to
"the collector is ignoring the rule". Cost of learning this: three regex
iterations and two unnecessary collector restarts. Always sample from the
raw index (`_sourceCategory=... | limit 1`) when authoring collector-side
regexes; `sec_record_*` samples are only valid for CSE-side work (tuning
expressions, rule expressions).

### JSON key order is not stable across collector restarts

Top-level and `EventData` key order in the collector's JSON rendering
changed after a collector service restart (2026-07-29). For multi-field
AND matching, use an order-insensitive alternation instead of one fixed
order (RE2 has no lookaheads):

```
(?s).*"EventID":"4769"(.*"A":"x".*"B":"y".*|.*"B":"y".*"A":"x".*)
```

## Overlapping partition routing expressions DUPLICATE data (verified 2026-10-08)

A message that matches the routing expression of more than one partition is
stored in **every** matching partition and each copy counts as ingest. There
is no "first match wins". Sumo's own partition docs say overlapping
expressions cause duplication and bill the overlap as additional ingest; a
live check on an org with two overlapping TRAFFIC partitions confirmed it:
each partition returned the full count for a fixed 10-minute window, and an
`(_index=A OR _index=B)` query scanned exactly twice the bytes of either
alone while returning one copy of each message (results are de-duplicated,
storage and billing are not).

- **Deliberate use:** carve a small, hot subset of an Infrequent-tier
  partition into a Continuous one (e.g. a few MB/day of firewall sessions
  for a specific App-ID) so dashboards can query it cheaply. The rows stay
  in the Infrequent partition too; that is the intended duplication.
- **Accidental use:** a second partition whose expression overlaps an
  existing one silently doubles that data's ingest from the day it is
  created. Before `create_partition`, diff the new expression against
  `list_partitions` output. Routing expressions are immutable, so the only
  fix is `decommission_partition` on one of them.
- Routing starts at ingest from creation time (first rows landed ~30 s after
  a create); nothing is backfilled.

### `isIncludedInDefaultSearch` is fixed by tier on non-Flex accounts

On a non-Flex org, `create_partition(... analytics_tier="continuous",
is_included_in_default_search=False)` returns 200 but persists `true`, and a
later `update_partition` with the flag is rejected:
`partition:invalid_partition_definition — "The 'isIncludedInDefaultSearch'
cannot be modified in case of non-flex tier..."` (reason
`IsIncludedInDefaultSearchMustBeNone(<name>,Continuous)`). Continuous
partitions are always in default search there; Frequent/Infrequent are
always excluded. Only Flex accounts can choose. `create_partition` reads the
partition back after the POST and returns a `warning` when the persisted flag
differs from the request (and returns the read-back object as `data`).

## Partition tiers vs Cloud SIEM forwarding (verified 2026-08-29)

Only **Continuous**-tier data is forwarded to Cloud SIEM. If a partition's
routing expression captures messages that an FER or source field marks
`_siemforward=true`, moving them to a `frequent` or `infrequent` partition
silently severs their CSE record flow: no error, no `sec_record_failure`
entries — the records simply stop being created. Verified in production
2026-08-29 by comparing `sec_record_*` volume before/after a category was
routed to an Infrequent partition (records dropped to zero at the routing
cutover while raw ingest continued normally; other categories on the same
org kept forwarding).

Corollaries:

- A post-change "CSE still flowing" check run minutes after the cutover can
  pass on pre-cutover drain. Verify on `_receipttime` at least an hour later.
- Decommissioning the partition restores forwarding (new data routes back to
  `sumologic_default`/Continuous). Data already in the decommissioned
  partition stays searchable via `_index=<name>` until retention expires.
- Safe carve pattern: gate the unwanted slice with `_siemforward=false` in
  the FER first, then route the partition on `_siemforward=false` itself —
  the partition can then never capture CSE-bound data by construction.
- The `isIncludedInDefaultSearch` flag is only honored for Continuous
  partitions; Frequent/Infrequent data always requires explicit `_index=` or
  `_dataTier=` scoping in searches.


## Search Job API: `from`/`to` are read as wall-clock in `timeZone` (verified 2026-09-03)

`POST /v1/search/jobs` takes naive ISO strings for `from`/`to` plus a `timeZone`,
and the spec's own wording is "the time zone if from/to is not in milliseconds".
That means the strings are interpreted IN that zone. Sending UTC-computed
bounds with a non-UTC zone shifts the whole window by the UTC offset: on a
production instance, `from=2026-09-02T12:00:00 to=2026-09-02T14:00:00` with
`timeZone=America/Chicago` returned records timestamped 17:00–19:00 UTC.
`parse_time(value, tz)` therefore computes relative times as wall-clock in the
job's zone; absolute ISO inputs pass through and are read in that zone too.
Zone names must be IANA (`America/Chicago`) — `PST`-style abbreviations do not
resolve client-side and are rejected for relative times.

## Dashboards v2: `GET /v2/dashboards` is token-paginated

Parameters are `limit` (default 50), `token`, `mode` — there is no `offset`.
Passing `offset=N` is silently ignored and the first page is returned again
(verified live 2026-09-03: `limit=3&offset=0` and
`limit=3&offset=3` returned identical IDs). Page with `paginate_token`; the
end-of-pages signal is a null `next`, not a short page.

## httpx: `ConnectTimeout` is not a `ConnectError`

`httpx.ConnectTimeout` and `httpx.PoolTimeout` subclass `TimeoutException`,
not `NetworkError`/`ConnectError`. A retry policy that catches `ConnectError`
for "the request never left" cases misses both — `_request_with_retry` lists
them explicitly (2026-09-03).
