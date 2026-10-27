# Sumo Logic Cloud SIEM Reference

Source: https://github.com/SumoLogic/sumologic-documentation/tree/main/docs/cse

## Core Concepts

Cloud SIEM (CSE) is a cloud-based system that collects logs/events from on-premises and cloud environments, correlates data to reduce investigation volume, and provides analyst/admin interfaces for threat detection.

**Platform uses Cloud SIEM Schema v3.** Field names and record structures follow this schema version.

Cloud SIEM processes ingested log data through a pipeline:

```
Raw Logs -> Ingest Mapping -> Log Mapping -> Records -> Signals -> Entities -> Insights
             (routing)        (field map)
```

- **Ingest Mapping**: Routes raw logs to the correct log mapper by mapping a source category to a vendor/product/format
- **Log Mapping**: Translates parsed fields into CSE Schema v3 record fields
- **Records**: Normalized log events mapped to the CSE Schema v3
- **Signals**: Fired when a detection rule matches one or more records
- **Entities**: IP addresses, usernames, hostnames, domains, etc. extracted from records
- **Insights**: Clusters of signals on the same entity within a detection window (default 14 days)

## Insight Lifecycle

### States
- `new` -> `inprogress` -> `closed`
- Closing requires a resolution: `Resolved`, `False Positive`, `Duplicate`, or `No Action`

### Severity (Activity Score)
- Score 0-39: Low
- Score 40-79: Medium
- Score 80-100: High
- Score >100: Critical

Severity is determined by the highest signal severity contributing to the insight.

## Entity Types

| Type | API Value | Common Log Fields |
|---|---|---|
| IP Address | `_ip` | `srcDevice_ip`, `dstDevice_ip` |
| MAC Address | `_mac` | `srcDevice_mac`, `dstDevice_mac` |
| Hostname | `_hostname` | `srcDevice_hostname`, `dstDevice_hostname`, `device_hostname` |
| Username | `_username` | `user_username` |
| Email | `_email` | `user_email` |
| Domain | `_domain` | `dns_queryDomain`, `http_url_rootDomain` |
| URL | `_url` | `http_url` |
| File | `_file` | `file_path`, `file_hash_sha256` |
| Command | `_command` | `commandLine` |
| Process | `_process` | `baseImage` |

> **Note:** These are CSE schema field names (CamelCase). In log search queries against `_index=sec_record_*`, field names are all lowercase (e.g., `srcdevice_ip`, `commandline`, `baseimage`). CamelCase silently returns zero results.

### Activity Scores
- 0: No activity
- 1-3: Low (normal background noise)
- 4-6: Medium (some suspicious signals)
- 7-9: High (multiple concerning signals)
- 10+: Critical (active threat indicators)

## SIEM Forwarding (`_siemforward`)

The `_siemforward` metadata field controls whether a log message is forwarded to Cloud SIEM for record creation.

- **`_siemforward=true`** -> the log is sent to CSE and becomes a normalized record
- **`_siemforward=false`** or absent -> the log stays in Log Management only; CSE never sees it

### How `_siemforward` gets set

`_siemforward` is typically set by a **Field Extraction Rule (FER)** scoped to a data source, not manually per-log. FERs can conditionally set the field based on log content, allowing selective forwarding.

This means the ratio of raw logs to CSE records is often **intentionally less than 1:1**. When investigating why CSE record volume is lower than raw log volume, always check the `_siemforward` FER configuration before assuming data is missing.

### Checking `_siemforward` status

```sql
-- Which source categories have logs forwarded to SIEM?
_sourceCategory=* | count by _sourceCategory, _siemforward | sort by _sourceCategory

-- What fraction of a specific source's logs are forwarded?
_sourceCategory="<category>" | count by _siemforward
```

## Querying CSE Records via Log Search

CSE records are stored in `_index=sec_record_*` partitions. **A partition's `name` field is the value used after `_index=` in queries** — for example, the partition named `sec_record_audit` is queried as `_index=sec_record_audit`. The records' own `_view` metadata field also equals the partition name, which is why `| count by _view` gives a record-type breakdown of `_index=sec_record_*` queries.

Run `list_partitions` (filter `indexType=NormalizedSecurityView`) to see the authoritative partition list per instance — don't infer the list from recent-traffic counts, since a partition can hold historical data while having no recent events.

For typed access without hand-building queries, use `query_records`, `query_endpoint_events`, `query_record_failures`, `query_signals`, and `pivot_entity` — they encode the field-name and JSON-extraction gotchas in this doc.

Example queries:

```sql
-- Log search syntax (not CSE rules syntax)
-- All authentication records
_index=sec_record_authentication

-- Failed logins
_index=sec_record_authentication
| where success=false
| count by user_username, srcdevice_ip
| sort _count desc

-- Network traffic by destination
_index=sec_record_network
| count by dstdevice_ip, dstport
| sort _count desc

-- Endpoint activity for a specific host
_index=sec_record_endpoint
| where device_hostname matches "*webserver*"
| timeslice 1h
| count by _timeslice, normalizedaction

-- DNS lookups inside the network partition (DNS is not its own partition)
_index=sec_record_network metadata_deviceeventid="dns.query"
| where dns_query matches "*.xyz" OR dns_query matches "*.top"
| count by dns_query, srcdevice_ip
| sort _count desc
```

## Log Fields vs Record Fields

**CRITICAL:** Raw logs and CSE records have **different field names**. Do not use raw log
metadata fields when querying `_index=sec_record_*` — they will silently return zero results.

CSE records are **generated from** raw logs by the SIEM pipeline (parser + log mapping),
but the resulting records have their own normalized schema. The original log metadata fields
(set by FERs or source configuration) are **not** carried over with the same names.

### Field name mapping

| Concept | Raw Log Field (on `_sourceCategory=...`) | Record Field (on `_index=sec_record_*`) |
|---|---|---|
| Vendor | `_siemVendor` | `metadata_vendor` |
| Product | `_siemProduct` | `metadata_product` |
| Source category | `_sourceCategory` | `metadata_sourcecategory` |
| Parser used | `_parser` | `metadata_parser` |
| Log mapping used | *(not present)* | `metadata_mappername` |
| Log mapping ID | *(not present)* | `metadata_mapperuid` |
| Event ID | *(varies by parser)* | `metadata_deviceeventid` |
| Parse timestamp | *(not present)* | `metadata_parsetime` |
| Source message ID | `_messageid` | `metadata_sourcemessageid` |
| Sensor zone | *(not present)* | `metadata_sensorzone` |
| Product GUID | *(not present)* | `metadata_productguid` |
| Org ID | `_orgid` | `metadata_orgid` |

### Common mistakes

```sql
-- WRONG: using raw log fields on record indexes (returns 0 results)
_index=sec_record_* _siemVendor=Keeper
_index=sec_record_* _siemProduct="Palo Alto"

-- CORRECT: using record metadata fields
_index=sec_record_* metadata_vendor=Keeper
_index=sec_record_* metadata_product="Palo Alto"

-- CORRECT: filter records by source category
_index=sec_record_* metadata_sourcecategory="/prod/firewall/paloalto"

-- CORRECT: find which log mapping created a record
_index=sec_record_* metadata_mappername="Keeper Authentication"

-- CORRECT: measure ingestion-to-parse delay
_index=sec_record_* metadata_vendor=Keeper
| (metadata_parsetime - _receipttime) / 1000 / 60 as cse_delay_min
| avg(cse_delay_min)
```

### Where each field lives

- **Raw log queries** (`_sourceCategory=...`): Use FER-set fields like `_siemVendor`,
  `_siemProduct`, `_parser`, `_siemforward`. These are metadata fields on the original
  log message before CSE processing.
- **Record queries** (`_index=sec_record_*`): Use `metadata_*` prefixed fields for
  pipeline metadata, and schema fields (like `user_username`, `srcdevice_ip`, `action`)
  for the normalized record content.
- **Failure queries** (`_index=sec_record_failure`): These are special — they retain
  the **raw log metadata fields** (`_sourceCategory`, `_sourceid`, etc.) because the
  log never made it through the mapping pipeline. The `_raw` field contains a JSON
  object with a `reason` field explaining the failure.

## Common Record Fields (Log Search)

> Field names in `_index=sec_record_*` log search queries are **all lowercase**. The CSE schema uses CamelCase (e.g., `srcDevice_ip`), but log search indexes flatten to lowercase (e.g., `srcdevice_ip`). CamelCase silently returns zero results.

> **Wildcards and quotes don't mix.** A `*` inside a quoted equality value is a literal asterisk: `name="Palo Alto*"` and `| where name = "Palo Alto*"` silently match nothing — with normal scanned_bytes, so this one doesn't even leave the 0-bytes tell. Unquoted scope globs work and are case-insensitive (`user_username=*logicmon*` matches `svc_logicmon` and `*LOGICMON*` does too), but unquoting only works for space-free values; for anything with spaces use `| where <field> matches "<glob>"`. Verified live 2026-07-16 with controlled pairs on sec_signal and sec_record_authentication.

| Field | Description |
|---|---|
| `srcdevice_ip` | Source IP address |
| `dstdevice_ip` | Destination IP address |
| `srcdevice_hostname` | Source hostname |
| `dstdevice_hostname` | Destination hostname |
| `user_username` | Username |
| `user_email` | User email |
| `normalizedaction` | Normalized action taken (logon, create, delete, allow, deny, etc.) |
| `success` | Boolean -- did the action succeed |
| `severity` | Event severity |
| `threat_name` | Threat/malware name if applicable |
| `file_path` | File path for endpoint events |
| `file_basename` | File basename for endpoint events |
| `file_hash` | File hash for endpoint events |
| `baseimage` | Process image path (sec_record_endpoint) |
| `parentbaseimage` | Parent process image path (sec_record_endpoint) |
| `commandline` | Command line (sec_record_endpoint) |
| `parentcommandline` | Parent command line (sec_record_endpoint) |
| `http_url` | URL for web/proxy events (sec_record_network) |
| `dns_query` | DNS query string (sec_record_network) |
| `dstport` | Destination port |
| `application` | Application name |
| `device_hostname` | Device hostname |
| `listmatches` | JSON array of match list hits |
| `_view` | Partition name (equals the `_index=` value) |
| `_siemsource` | `RECORD` for sec_record_*, `SIGNAL` for sec_signal |

GeoIP enrichment adds sub-fields to IP fields: `srcdevice_ip_city`, `srcdevice_ip_countrycode`, `srcdevice_ip_countryname`, `srcdevice_ip_region`, `srcdevice_ip_asnorg`, `srcdevice_ip_asnnumber`, `srcdevice_ip_isinternal`, `srcdevice_ip_latitude`, `srcdevice_ip_longitude`. Same pattern for `dstdevice_ip_*` and `device_ip_*`.

## CSE Record Index Partitions

CSE provisions a fixed set of NormalizedSecurityView partitions per instance. Run `list_partitions` to see them (filter `indexType=NormalizedSecurityView`).

| Partition | Content |
|---|---|
| `sec_record_authentication` | Login/auth events |
| `sec_record_audit` | Cloud/SaaS audit logs |
| `sec_record_endpoint` | EDR, process, file activity |
| `sec_record_network` | Network flows, firewall, web/proxy, DNS |
| `sec_record_email` | Email events |
| `sec_record_notification` | Alerts forwarded from third-party tools |
| `sec_record_failure` | **Failed** records — logs forwarded to SIEM that could not be mapped to a record |
| `sec_signal` | Fired signals (longer retention than records) |
| `sec_record_*` | Wildcard for all record types |

> **Note:** There is no separate `sec_record_dns` or `sec_record_web` partition — DNS and web/proxy events land in `sec_record_network`. Filter by `metadata_deviceeventid` or `metadata_mappername` to narrow within the network partition.

## Inventory Data Pipeline

Inventory data follows a **completely separate pipeline** from records. It feeds CSE's entity database directly — enriching user, computer, and other entities with organizational attributes — and does NOT produce `sec_record_*` entries.

```
Raw Logs -> Records -> Signals -> Entities -> Insights    (normal pipeline)
Raw Logs -> Entity Enrichment (direct)                    (inventory pipeline)
```

### `_siemDataType=Inventory`

The `_siemDataType` field tells CSE to route data through the inventory pipeline instead of the record pipeline. When `_siemDataType=Inventory` is set on a log message, CSE:

1. Skips the parser/log-mapping record pipeline entirely
2. Feeds the data directly into the entity database
3. Produces **zero** `sec_record_*` entries and **zero** `sec_record_failure` entries

This means inventory sources will always show the "silent source" pattern in audits: `_siemforward=true`, high raw volume, zero records, zero failures. **This is expected behavior, not a bug.**

### How `_siemDataType` gets set

**`_siemDataType` must be set as a source-level field on the collector source configuration.** It cannot be set via FER — FER parse expressions using `"Inventory" as _siemDataType` will silently fail because the parse anchor searches for the literal string "Inventory" in the raw message body. Unlike `_siemforward` (which can be set by FERs), `_siemDataType` is only recognized when set as source-level metadata.

Set it via the Collector Management API:
```
update_source(instance, collector_id, source_id, fields='{"_siemDataType": "Inventory"}')
```

Or in the Sumo UI: Edit the source → +Add Field → name: `_siemDataType`, value: `Inventory`.

### Windows Active Directory Inventory Source

The most common inventory source type. Sumo Logic's installed collector includes a dedicated `ActiveDirectory` source type that performs periodic LDAP dumps of the AD directory.

**Source configuration:**
- `sourceType`: ActiveDirectory
- `name`: AD (convention)
- `category`: /ad (convention)
- `interval`: 86400 (24h default)
- Collector must run on a Domain Controller or domain-member server

**Required source-level fields:**

| Field | Value | Set by |
|---|---|---|
| `_siemForward` | true | Collector (automatic) |
| `_siemVendor` | Microsoft | Collector (automatic) |
| `_siemProduct` | Windows | Collector (automatic) |
| `_siemFormat` | inventory | Collector (automatic) |
| `_siemDataType` | Inventory | **Manual — must be added explicitly** |

The collector automatically sets 4 of 5 required fields. Only `_siemDataType=Inventory` needs to be added manually. Without it, CSE never picks up the inventory data and entity enrichment is absent.

**Data collected:** Users (sAMAccountName, UPN, SID, memberOf, OU, department, account status), computers (dNSHostName, OS, SID), groups, OUs, containers, DNS nodes, GPOs. Each object is a separate JSON message.

**Verification:**
```sql
-- Check if inventory data has _siemDataType set (should match raw volume)
_sourceCategory=/ad _siemDataType=Inventory | count

-- Check entity enrichment is working (look for AD attributes on user entities)
-- Use get_entity() in CSE to check a known user for department, groups, OU
```

### Custom Inventory Sources

For non-AD inventory data, use an HTTP source with `_siemdatatype=inventory` set as a source field, plus a webhook and scheduled search to push inventory payloads. The payload must include `{"customInventory": true, "type": "user"|"computer", "source": "YourSourceName"}`. See Sumo docs: https://www.sumologic.com/help/docs/cse/administration/custom-inventory-sources/

## Investigating SIEM Record Failures

The `sec_record_failure` index contains all logs that were forwarded to Cloud SIEM
(`_siemforward=true`) but **failed** to produce a normalized record. Common causes
include missing log mappings, malformed log data, or mapping rules that don't cover
all subtypes of a source.

### Step 1 — Find failures by source category

```sql
_index=sec_record_failure
| count by _sourceCategory
| sort by _count desc
```

### Step 2 — Determine if ALL or only SOME records from a source are failing

Compare the failure count against the raw log volume for the same `_sourceCategory`.
Because `_siemforward` FERs may forward only a subset of raw logs, the comparison is
an upper bound — but when failure count ≈ raw log count, the source is completely
broken.

```sql
-- Raw log volume for the same source
_sourceCategory="/prod/firewall/watchguard"
| count by _sourceCategory
```

- **Failure count ≈ raw log count** → ALL records failing (missing or broken log mapping)
- **Failure count << raw log count** → partial failure (some log subtypes not mapped)

### Step 3 — Inspect sample failures to diagnose

```sql
_index=sec_record_failure _sourceCategory="/prod/firewall/watchguard"
| limit 10
```

Look at the raw message content to determine why the mapping failed — typically the
log format doesn't match any installed log mapping, or required fields couldn't be
extracted.

## Threat Hunting Patterns

> All queries below use **log search syntax** (not CSE rules syntax).

### Brute force detection
```sql
_index=sec_record_authentication
| where success=false
| timeslice 5m
| count by _timeslice, user_username, srcdevice_ip
| where _count > 10
```

### Lateral movement indicators
```sql
_index=sec_record_authentication
| where success=true
| count_distinct(dstdevice_hostname) as targets by user_username
| where targets > 5
| sort targets desc
```

### Large data exfiltration
```sql
_index=sec_record_network
| where direction="outbound"
| sum(bytesout) as total_bytes by srcdevice_ip, dstdevice_ip
| where total_bytes > 100000000
| sort total_bytes desc
```

### New admin accounts
```sql
_index=sec_record_audit
| where normalizedaction="create" AND targetuser_role matches "*admin*"
| fields timestamp, user_username, targetuser_username, srcdevice_ip
```

## Querying CSE Signals via Log Search

Signal records live in `_index=sec_signal`. **All signals share the same fixed metadata:** `_sourcecategory="asoc/SIGNAL"`, `_collector="Signal"`, `_source="Signal"`, `_sourcename="cse"`, `_sourcehost="cse"`, `_siemsource="SIGNAL"`, `_raw=""` (always empty).

For typed access, prefer `query_signals` — it handles JSON `entities` extraction, severity numeric casting, and the suppressedreasons filter automatically.

### Signal field reference

| Field | Description | Example |
|---|---|---|
| `ruleid` | Rule ID | `LEGACY-S00026`, `MATCH-S00150` |
| `rulename` / `name` | Rule display name | `DNS Lookup of High Entropy Domain` |
| `description` | Rule description text | |
| `summary` | Signal summary | `High entropy domain: example.com` |
| `severity` | Severity (string, 0-10) — cast with `todouble()` before arithmetic | `2` |
| `entities` | JSON array of entity objects — no top-level `entity` field | `[{"id":"_ip-10.0.51.220","type":"_ip","value":"10.0.51.220","criticality":"default","suppressed":false}]` |
| `fullrecords` | JSON array of triggering record(s) with ALL fields — field names inside use **CamelCase** (`srcDevice_ip`), the opposite of top-level `sec_record_*` fields | (large JSON blob) |
| `tags` | JSON array of MITRE ATT&CK tags | `["_mitreAttackTactic:TA0010","_mitreAttackTechnique:T1568"]` |
| `matchexpression` | Rule match expression | |
| `contenttype` | Signal content type | `RULE` |
| `attackstage` | MITRE tactic stage | `Exfiltration` |
| `suppressedreasons` | Absent when not suppressed; JSON array of reasons when suppressed. `= "[]"` and `= ""` NEVER match — filter with `isEmpty(suppressedreasons)` | `["signal:uuid"]` |
| `createdtimestamp` | Signal creation time (epoch ms) | `1778249715553` |
| `timestamp` | Source event time (epoch ms) | `1778249703000` |
| `prototype` | Whether this is a prototype signal | `false` |

### Key gotchas

- **There is no top-level `entity` field.** The entity data is in `entities`, a JSON array. Using `count by entity` will silently return 0 bytes scanned. Extract entity values with JSON operators:
  ```sql
  _index=sec_signal
  | json field=entities "[0].value" as entity_value
  | json field=entities "[0].type" as entity_type
  | count by entity_value
  | sort -_count
  ```
- **`severity` is a string**, not a number. Cast with `todouble(severity)` before arithmetic.
- **`suppressedreasons`** is ABSENT on unsuppressed signals — the list-API's empty `[]` does not serialize into the index. `where suppressedreasons = "[]"` and `= ""` match nothing, ever (string equality never matches a missing field). Filter unsuppressed with `isEmpty(suppressedreasons)`; suppressed with `!isEmpty(...)`. There is also no `suppressed` boolean index field (that's a list-API object field) — `count by suppressed` silently returns 0; derive it: `| if(isEmpty(suppressedreasons), "false", "true") as suppressed`. Verified live 2026-07-15 (two production instances).
- **`fullrecords`** contains the complete triggering CSE record(s) as JSON. Field names inside `fullrecords` use CamelCase (e.g., `srcDevice_ip`), unlike top-level `sec_record_*` fields which are lowercase.
- **`_raw` is always empty** on signal records. All data is in named fields.
- **There is no `rule_type` field.** Use the rule ID prefix (`MATCH-`, `THRESHOLD-`, `CHAIN-`, etc.) or cross-reference with `list_rules`.

### sec_insights does not exist

There is no `sec_insights` partition. Insights are not stored in a searchable log index — access them via the CSE API (`list_insights`, `get_insight`).

```sql
-- Count signals by rule (impact-ranked)
_index=sec_signal
| count by rulename, ruleid, severity
| todouble(severity) as sev_num
| _count * sev_num as impact_score
| sort -impact_score

-- Extract source category from underlying records
_index=sec_signal
| json field=fullrecords "[0]._sourceCategory" as src_cat
| count by src_cat, rulename
| sort -_count

-- Suppression status per rule
_index=sec_signal
| where rulename = "<rule_name>"
| if(isEmpty(suppressedreasons), "not_suppressed", "suppressed") as suppression_status
| count by suppression_status
```

## Which Syntax Do I Use?

| If you're writing... | Use this syntax | Reference |
|---|---|---|
| `run_search` / `run_aggregation` query | Log search syntax | `sumo://reference/query-language` |
| Scheduled search query | Log search syntax | `sumo://reference/query-language` |
| Monitor query | Log search syntax | `sumo://reference/query-language` |
| Query against `_index=sec_record_*` | Log search syntax | `sumo://reference/query-language` |
| CSE match/chain/threshold/aggregation rule expression | CSE rules syntax | `sumo://reference/cse-rules-syntax` |
| Rule tuning expression | CSE rules syntax | `sumo://reference/cse-rules-syntax` |
| Suppression filter expression | CSE rules syntax | `sumo://reference/cse-rules-syntax` |

## Ingest Mappings vs Log Mappings

These are two distinct layers in the CSE ingestion pipeline. They have separate UI pages and serve different purposes.

### Ingest Mappings (routing layer)

An ingest mapping routes raw log data from a Sumo Logic source category to the correct log mapper. It answers: "for logs from this source category, which vendor/product/format should CSE use to find the right log mapping?"

**Configuration fields:**
- **Source category** — the `_sourceCategory` value to match
- **Format** — `JSON`, `CEF`, `LEEF`, or `Unstructured`
- **Vendor** and **Product** — identifies which log mapping family to use
- **Event ID pattern** — optional regex to further distinguish log subtypes

**When ingest mappings are needed:**
- When no OOTB parser or Cloud-to-Cloud (C2C) connector exists for the log source
- When you're forwarding logs via syslog or HTTP and CSE can't auto-detect the vendor/product
- NOT needed when a C2C connector or OOTB parser already handles the source — those set `_siemVendor`/`_siemProduct` automatically

**Format behavior:**
- **JSON**: vendor and product must be explicitly specified in the ingest mapping, since there's no standard header to extract them from
- **CEF/LEEF**: vendor and product are extracted from the message header itself (CEF: `CEF:0|vendor|product|...`, LEEF: `LEEF:1.0|vendor|product|...`), so the ingest mapping only needs the format
- **Unstructured**: requires a parser to extract fields; vendor/product set via FER or ingest mapping

**UI location:** `/cloud-siem-ingest-mappings`

### Log Mappings (field-level layer)

A log mapping translates parsed log fields into CSE Schema v3 record fields. It answers: "for a log from this vendor/product with this event ID, which parsed fields map to which CSE schema fields?"

**Configuration fields:**
- **Vendor**, **Product**, **Event ID pattern** — matching criteria (must align with what the ingest mapping or parser provides)
- **Record type** — `Authentication`, `Audit`, `AuditFile`, `Network`, `Endpoint`, `DNS`, `Email`, `Notification`, `NetworkFlow`, etc.
- **Fields** — array of `{name, value, alternateValues, lookup, ...}` mappings from parsed field names to CSE schema field names

**UI location:** `/log-mappings`

### Data flow

```
Raw Log (with _sourceCategory)
  │
  ├─ C2C / OOTB Parser path:
  │    Parser sets _siemVendor, _siemProduct, event_id
  │    → Log Mapping matches on vendor/product/eventId
  │    → CSE Record
  │
  └─ Custom / syslog path:
       Ingest Mapping matches on _sourceCategory
       → Sets vendor/product/format
       → Log Mapping matches on vendor/product/eventId
       → CSE Record
```

## Creating Custom Parsers and Log Mappings

When a log source has no OOTB parser or log mapping — or the existing one is wrong — you need to create a custom parser, a log mapping, and potentially an ingest mapping. This is the full pipeline fix workflow.

### Step 1 — Create or fix the parser

Parsers live in the Parser Library under `/Parsers`. The hierarchy is:

```
/Parsers                        ← root (immutable)
  /Parsers/System               ← system parsers (read-only via API)
    /Parsers/System/Shared      ← shared transforms (Syslog Headers, etc.)
    /Parsers/System/Default     ← vendor-specific OOTB parsers
  /Parsers/Custom               ← user-created parsers (writable via import)
```

**System folders are read-only via the API** — `create_parser` and `copy_parser` into `/Parsers/System/*` will fail with 400 or 403. Use `import_parser` to the **root** `/Parsers` folder with a nested folder structure to place parsers under `/Parsers/Custom/`.

A parser stanza defines:
- **Dependencies**: `INCLUDE:/Parsers/System/Shared/Syslog Headers=true` to reuse shared transforms
- **Transforms**: Regex-based field extraction (`TRANSFORM`, `TRANSFORM_FIELD_IF_PRESENT`)
- **Time parsing**: `START_TIME_FIELD` and `TIME_PARSER`
- **MAPPER fields**: These are critical — they determine which log mapping picks up the parsed output:
  - `MAPPER:vendor` — must match a log mapping's `vendor` field
  - `MAPPER:product` — must match a log mapping's `product` field
  - `MAPPER:event_id` — extracted value used for log mapping event ID matching

### Step 2 — Create a log mapping

Log mappings translate parsed fields into CSE Schema v3 records. Key configuration:

- **`recordType`**: The CSE record type (`Authentication`, `Audit`, `AuditFile`, `Network`, `Endpoint`, `DNS`, etc.)
- **`productGuid`**: Must reference an **existing** vendor/product GUID in the system. Find one from an existing log mapping for the same vendor via `list_log_mappings` or `get_log_mapping`.
- **`fields`**: Array of field mappings, each with:
  - `name`: CSE schema field name (e.g., `user_username`, `file_path`, `action`)
  - `value`: Source field name from the parser output (e.g., `USER`, `FILE_PATH`)
  - `valueType`: Usually `"fieldValue"` for dynamic fields or `"constant"` for static values
  - `alternateValues`: Fallback field names if the primary value is absent
  - `skippedValues`: Values to treat as empty (e.g., `["-", "null"]`) — **must not contain empty strings**
  - `lookup`: For fields like `normalizedAction`, maps raw values to normalized CSE values

### Step 3 — Route logs to the mapping

There are two ways to route logs to your log mapping:

**Option A: FER (most common for custom parsers)**

The Field Extraction Rule sets the metadata that routes logs to the correct parser and log mapping:

```
"true" as _siemForward
| "/Parsers/Custom/YourParser" as _parser
| "VendorName" as _siemvendor
| "ProductName" as _siemproduct
```

The `_siemvendor` and `_siemproduct` values must match the log mapping's vendor/product fields, and `_parser` must be the full path to the parser in the Parser Library.

**Option B: Ingest mapping (when no parser is needed)**

If the log source is already JSON with predictable field names, create an ingest mapping instead of a parser+FER. The ingest mapping routes `_sourceCategory` to the correct vendor/product/format, and the log mapping handles field translation directly. This avoids needing a custom parser for simple JSON sources.

### Verification

After applying changes, wait 5-10 minutes for new logs to flow through, then check:

```sql
-- Check failures are decreasing
_index=sec_record_failure _sourceCategory="/your/source/category"
| timeslice 15m | count by _timeslice

-- Check records are being created
_index=sec_record_* metadata_sourcecategory="/your/source/category"
| count by metadata_mappername
```

## Detection Rules

Cloud SIEM includes a library of **built-in detection rules** that fire signals based on record patterns. Rules cover common threat scenarios including brute force, lateral movement, data exfiltration, and more. Custom rules can be written using the CSE rule syntax.

**IMPORTANT:** CSE rule expressions, rule tuning expressions, and suppression filter expressions use **CSE rules syntax**, which is a different language from the Sumo Logic log search query language. See the `sumo://reference/cse-rules-syntax` resource for the full syntax reference. Key differences: wildcards use `LIKE '%pattern%'` (not `matches`), regex uses `RLIKE` (Java regex, not RE2), and field names use dot notation (`srcDevice.ip`) in API responses. In log search queries against `_index=sec_record_*`, field names use **lowercase underscore notation** (`srcdevice_ip`). The two syntaxes also differ on array fields like `listMatches` — see the Match Lists section below.

### Match Lists & Suppressed Lists
- **Match lists**: Define sets of known-good values (approved IPs, safe usernames) to reduce false positives. When a record field value matches an item in a match list, the record's `listMatches` field is populated with the list name. **IMPORTANT: To exclude match list hits in log search queries, you MUST use a `where` clause — the search scope syntax `!listmatches="*list_name*"` silently fails because `listMatches` is an array field.** Correct: `| where !(listmatches contains "list_name")`
- **`targetColumn` is a typed classifier, not a wildcard match**: A match list's `targetColumn` (e.g., `Hostname`, `Ip`, `Username`) tells CSE which record fields the matching engine evaluates against. It does **not** check every string field that happens to contain the value. `targetColumn=Hostname` matches hostname-class fields like `dstDevice_hostname` (positive control: an `RDP_admin_hosts` list correctly suppresses MATCH-S01056 when the destination hostname matches a list item), but does **not** match the `application` field even when values are byte-identical. Empirically confirmed: a `verified_applications` list (`targetColumn=Hostname`) populated with values like `PDQInventory-Scanner-1` in both lowercase and CamelCase produced **zero** `listMatches` hits over 50h despite records carrying `application=PDQInventory-Scanner-1` (~7.9 GB scanned). There is no `Application` or `Process` `targetColumn` in the 17 supported values, so for application-name exclusions use a **rule tuning expression** with `application IN (...)` bound to the rule directly — not a match list.
- **Suppressed lists**: Define values to exclude from rule matching entirely (e.g., vulnerability scanners, backup accounts)

### Scheduled Search Signal Generation

Scheduled searches can generate CSE signals directly without needing an intermediate HTTP source, log mapping, or match rule. Configure the scheduled search with `CseSignalNotificationSyncDefinition` notification type.

**Required output fields in the query:**
- `normalizedseverity` — numeric 0-10 (maps to signal severity)
- `stage` — MITRE ATT&CK tactic: `Initial Access`, `Lateral Movement`, `Credential Access`, `Execution`, `Persistence`, `Privilege Escalation`, `Defense Evasion`, `Discovery`, `Collection`, `Exfiltration`, `Command and Control`, `Impact`, `Reconnaissance`, `Resource Development`
- At least one entity field: `user_username`, `srcDevice_ip`, `dstDevice_ip`, `srcDevice_hostname`, `dstDevice_hostname`, `device_ip`, etc.

All other fields should be aliased to match the selected CSE record type schema. The scheduled search name becomes the signal name in CSE.

**Example — Impossible travel detection via haversine (log search syntax):**
```sql
-- Log search syntax (this is a scheduled search query, NOT a CSE rule expression)
_index=sec_record* srcdevice_ip_latitude=* normalizedaction="logon"
| where !(listmatches contains "corporate_egress_ips")
| timeslice 30m
| min(srcdevice_ip_latitude) as min_lat, max(srcdevice_ip_latitude) as max_lat,
  min(srcdevice_ip_longitude) as min_lon, max(srcdevice_ip_longitude) as max_lon,
  count as login_count, values(srcdevice_ip) as ips,
  values(srcdevice_ip_city) as cities
  by _timeslice, user_username
| where min_lat != max_lat or min_lon != max_lon
| haversine(min_lat, min_lon, max_lat, max_lon) as distance_km
| distance_km * 0.621371 as distance_miles
| where distance_miles > 500
| "Initial Access" as stage
| 7 as normalizedseverity
| ips as srcDevice_ip
```

**Tuning scheduled-search signals — CSE TEs cannot bind here.** Signals generated by `CseSignalNotification` scheduled searches carry rule IDs of the form `SUMOSEARCH-*` (and rulename = the scheduled search's name). These IDs appear in `sec_signal` exactly like CSE-rule signal IDs, but the rule definitions live in the scheduled-searches API, not the CSE rules API. Concretely:

- `list_rules` does not return SUMOSEARCH-* rules — filtering the rules cache by `id contains "SUMOSEARCH"` returns 0 even when the rule is actively producing signals.
- `create_rule_tuning_expression` with `rule_ids="SUMOSEARCH-S00001"` returns **400 Bad Request** with no useful message body. The CSE TE engine doesn't recognize the binding because the rule isn't CSE-managed.
- To suppress noise from a scheduled-search signal, **edit the underlying scheduled search query** (add a `where` clause excluding the noisy entity, source category, etc.) and re-import via the Content Import API. The signal generation happens during the scheduled-search execution, before CSE ever sees the records.

Verifying that a SUMOSEARCH-* rule is actually still alive (vs leftover historical signals from a deleted search): run `query_signals` over the last 7-14 days grouped by `ruleid`. Non-zero recent volume means the search is still scheduled; zero means the search was unscheduled or deleted and no further tuning is needed.
