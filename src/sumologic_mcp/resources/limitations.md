# Known Limitations and Blind Spots

Things the Sumo Logic MCP server and underlying APIs cannot do.

---

## Collector Management

| Limitation | Why | Workaround |
|---|---|---|
| Cannot restart collectors remotely | Requires OS-level access to the machine running the collector agent | User must SSH/RDP into the host and restart the collector service |
| Cannot read collector log files | Collector logs are on the local filesystem of the host machine | Check collector health via `GET /api/v1/collectors/{id}` (alive status, lastSeenAlive), or have the user check the host |
| Cannot push configuration changes to installed collectors | The API can create/update collector metadata, but the collector agent must pull changes on its own cycle | Update via API, then wait for the collector's sync interval (typically 1-5 minutes) |

---

## Parsing and Field Extraction

| Limitation | Why | Workaround |
|---|---|---|
| ~~Cannot manage parser assignments~~ | ~~No documented REST API~~ | **Resolved** — use `search_parsers`, `get_parser`, `get_parser_by_path`, `create_parser`, `update_parser`, `copy_parser`, `delete_parser`, `export_parser`, `import_parser` tools via `/v1/parsers` |
| ~~Cannot create or modify field extraction rules (FER)~~ | ~~No documented REST API~~ | **Resolved** — use `list_fers`, `get_fer`, `create_fer`, `update_fer`, `delete_fer` tools via `/v1/extractionRules` |
| ~~Cannot view or modify parser library content~~ | ~~No documented REST API~~ | **Resolved** — full Parsers Library CRUD via `/v1/parsers` including search, copy, move, export/import, lock/unlock |
| Cannot create/copy parsers into System folders | `/Parsers/System` and subfolders are read-only via API (400/403) | Use `import_parser` to the root `/Parsers` folder with a nested `Custom` folder structure |
| Cannot create new vendor/product entries for log mappings | The `/vendors-and-products` endpoint is GET-only; `productGuid` must reference an existing catalog entry | Look the GUID up with `list_log_mapping_vendors_and_products` (the catalog has ~340 entries), or reuse one from an existing mapping for the same product |
| ~~Cannot test a parser against sample data~~ | ~~No API endpoint for parser validation~~ | **Resolved** — `test_parser` dry-runs stanzas against sample messages via the (undocumented but stable) parserTester endpoint without touching the Library |

---

## CSE (Cloud SIEM)

| Limitation | Why | Workaround |
|---|---|---|
| ~~Cannot create CSE record mappings~~ | ~~No documented API~~ | **Resolved** — use `list_log_mappings`, `get_log_mapping`, `create_log_mapping`, `update_log_mapping`, `delete_log_mapping` tools via `/sec/v1/log-mappings` |
| Cannot manage entity configuration rules | No documented API for entity configuration (naming/normalization rules, criticality levels) beyond per-entity writes | Per-entity criticality, tags and suppression are covered by `update_entity_criticality`, `update_entity_tags`, `suppress_entity`; the configuration rules themselves are UI-only (CSE > Configuration > Entities) |
| ~~Cannot create new rules via API~~ | ~~No documented create endpoint for all rule types~~ | **Resolved** — `create_match_rule`, `create_threshold_rule`, `create_chain_rule`, `create_aggregation_rule`, `create_first_seen_rule`, `create_outlier_rule` cover every user-creatable rule type via the type-specific `/sec/v1/rules/<type>` endpoints |
| Cannot access the CSE Investigator UI | This is a browser-based interface, not an API | User must access the Sumo Logic UI |

---

## Search and Query

| Limitation | Why | Workaround |
|---|---|---|
| Cannot access Sumo Logic Log Reduce | Log Reduce is an ML-powered feature accessible only through the UI | Use `count by`, `topk`, and `dedup` operators to approximate reduction manually |
| Cannot query archive/infrequent access tier without explicit parameters | The Search Job API defaults to the continuous tier | Use `byReceiptTime: true` in the search job request body |
| Cannot execute subqueries via the API efficiently | Subqueries add significant execution overhead and have stricter limits | Break subqueries into multiple separate searches and join results client-side |
| Cannot get real-time streaming results | The Search Job API is async poll-based. No WebSocket or SSE streaming endpoint | Poll every 2-5 seconds. Minimum latency is the poll interval |

---

## Monitoring and Alerting

| Limitation | Why | Workaround |
|---|---|---|
| Cannot access monitor execution history with analyst notes | The Monitors API exposes trigger state and history but not analyst annotations | Use CSE insight notes for security monitors. For non-CSE monitors, maintain an external log |
| Cannot bulk-mute monitors | The mute endpoint is per-monitor | Loop through monitor IDs and call mute individually |
| Cannot create notification connections via Monitors API | The Monitors API references connections by ID but doesn't create them | Use `POST /v1/connections` to create webhook connections, or use `create_webhook_connection` tool |

---

## Scheduled Searches

| Limitation | Why | Workaround |
|---|---|---|
| Cannot use `/v1/scheduledSearches` on all deployments | The endpoint returns `404` on some orgs/access key configurations | Use the Content Import API: `POST /v2/content/folders/{folderId}/import` with `SavedSearchWithScheduleSyncDefinition` |
| ~~Cannot edit a scheduled search in-place via Content Import~~ | ~~Content Import only creates~~ | **Resolved** — `update_scheduled_search` exports the definition, applies the changes, and re-imports with `overwrite=true` into the original parent folder (refusing if that folder cannot be resolved, so the old schedule never keeps firing beside a copy); the content ID may change on rename |
| Cron expressions must be Quartz format | Content Import uses Quartz (6-7 fields with seconds), not unix (5 fields) | Use format: `0 */15 * * * ? *` instead of `*/15 * * * *` |

---

## Platform and Administration

| Limitation | Why | Workaround |
|---|---|---|
| Cannot manage SSO/SAML configuration via API | No documented API | Done via UI (Manage Data > Users and Roles > Authentication) |
| Cannot query data across multiple regions from a single API call | Each region has its own API endpoint | Use the `instances` parameter to fan out across multiple instances/regions in parallel — results are returned in a single consolidated response keyed by instance name |

---

## Search Limits

- Max query length: 15,000 characters
- Max concurrent jobs: 200 per org (API-initiated)
- API limits: 4 requests/second (240/minute) per user and 10 concurrent
  requests per access key. The server paces locally per access key
  (`SUMO_MCP_MAX_IN_FLIGHT`, `SUMO_MCP_REQUESTS_PER_SECOND`); multiple keys
  for one user and other processes still share that user's upstream rate
  limit. Rate-limit responses are retried.
- Aggregations with >10,000 unique keys may be truncated
- Max search results: 100,000 messages per job
- `_timeslice` minimum is 1 minute
- Maximum time-series buckets: 10,000

---

## UI-Only Features

The following features are only accessible through the Sumo Logic web interface:

- **Service Maps** -- Automatic service topology visualization from trace data
- **Log Reduce** -- ML-powered log pattern deduplication
- **Interactive Query Builder** -- Visual query construction
- **Dashboard sharing UI** -- Share links and permission management
- **CSE Investigator** -- Security incident investigation workspace
- **CSE Entity pages** -- Detailed entity profiles and timelines
- **CSE Rule testing UI** -- Test rules against historical data
