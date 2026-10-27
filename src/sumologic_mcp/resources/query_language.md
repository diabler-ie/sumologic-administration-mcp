# Sumo Logic Search Query Language Reference

> **This reference covers log search syntax** — the language used in `run_search`, `run_aggregation`, scheduled searches, and the Sumo Logic search UI. CSE rule expressions, tuning expressions, and suppression filters use a **different language** with different operators (`LIKE` vs `matches`, `&&` vs `AND`). See `sumo://reference/cse-rules-syntax` for CSE-specific syntax.

Source: https://github.com/SumoLogic/sumologic-documentation/tree/main/docs/search

## Query Structure

```
[source filters] | [parse/extract] | [filter] | [aggregate] | [sort/limit]
```

## Source Filters (Scope)

| Filter | Example | Notes |
|---|---|---|
| `_sourceCategory` | `_sourceCategory=prod/apache` | Wildcards supported |
| `_index` | `_index=sec_record_audit` | Partition name (see below) |
| `_view` | `_view=sec_record_audit` | Equals the partition name on partition-routed records |
| `_sourceName` | `_sourceName=*/var/log/syslog` | |
| `_collector` | `_collector=prod-collector` | |
| `_source` | `_source=access-logs` | |

Combine: `_sourceCategory=prod* AND _sourceName=*/app.log`

Default scope (no filter): queries continuous tier only.

### `_index`, `_view`, and partitions

**A partition's `name` field is the value used after `_index=` in queries.** The `_view` metadata field on each record holds the partition name as well — that's why `| count by _view` produces a record-type breakdown of `_index=sec_record_*` queries. Use the `list_partitions` tool to discover the partition names available on an instance; the term "partition" in the API maps directly to what queries call "index."

Two silent-zero traps (both verified live 2026-07-23 with controlled pairs; the query linter warns on both):

- **`_index=*` (bare star) matches NO indexes.** The search completes "successfully" with 0 results / 0 bytes scanned — it does not mean "all indexes." Omit the term entirely (default scope) or use a prefix wildcard (`_index=sec_record*`, which works). Verified: `_index=* _collector="X" | count` → 0 / 0 bytes; the identical query without the term → 29k messages / 10.8GB.
- **`_index` is a search modifier, not a per-row field — never group by it.** `| count by _index` silently returns 0 results / 0 bytes; `| count by _view` on the same scope returns the real breakdown. Rows carry the partition name only in `_view`.

Both share the silent-zero signature: deterministic 0 results, 0 bytes scanned, flat ~2s completion (real scans take 15s+).

Partitions can overlap: a message matching several routing expressions is stored (and billed) in each one, and `(_index=A OR _index=B)` scans both while returning one copy per message. See api_gotchas § "Overlapping partition routing expressions DUPLICATE data".

For CSE record/signal partitions specifically, prefer the typed tools (`query_records`, `query_signals`, `query_endpoint_events`, `query_record_failures`, `pivot_entity`) — they encode the schema's lowercase-field-name convention and the `entities` JSON-array extraction pattern that hand-written queries often miss.

## Keyword Search

- Simple: `error`
- Phrase: `"connection refused"`
- Boolean: `error AND timeout`, `error OR warning`, `NOT debug`
- Wildcard in keyword: `err*`, `time?ut`
- Field search: `status=500`, `level=ERROR`
- **Partial-IP phrases match nothing.** An IP is one token, so `"::ffff:10.0.1"` or `"10.0.1"` never matches `::ffff:10.0.1.50` (verified 2026-10). Keyword the full address, or parse the IP with `parse regex` and filter it in a `where`.

## Parse Operators

### parse (anchor-based)
```
parse "User * logged in from *" as user, ip
parse regex "(?<ip>\d+\.\d+\.\d+\.\d+)"
```

### extract
```
| extract "(?<method>[A-Z]+) (?<url>\S+) HTTP"
```

### json
```
| json field=_raw "user.name" as username
| json auto
```

### csv / xml
```
| csv _raw extract 1 as field1, 2 as field2
```

### keyvalue
```
| keyvalue "key1", "key2"
| kv regex "="
```

## Filter & Transform

### `as` — Field Aliasing and Constants

The `as` operator is the most-used operator in Sumo Logic. It has two modes:

**Alias an existing field:**
```
| count by status as status_code          # rename output field
| sum(bytes) by host as total_bytes       # rename aggregate output
```

**Create a constant field (assign a fixed value to every row):**
```
| "production" as environment             # add a constant column
| now() as query_time                     # add current timestamp
| 1 as marker                             # add a flag field
```

**With parse operators (captures matched text into named fields):**
```
| parse "User * logged in from *" as user, ip
| parse regex "status=(?<code>\d+)" as http_code
| json "request.user" as username
```

> **Note:** Fields created by `parse`, `json`, `extract`, and aggregate operators are strings by default. Use `tonumber()` to convert for math operations.

### Other Filter & Transform Operators

| Operator | Example |
|---|---|
| `where` | `\| where status >= 400` |
| `matches` | glob: `\| where name matches "*$"` (literal suffix, `*` wildcard). Regex: `\| where name matches /.*\$/` — the regex form must match the **whole string**, so `/\$$/` never matches `HOST$` (verified 2026-10-08). `replace(f, /\$$/, "")` is a search, not a full match, and works as expected. |
| `if` | `\| if(status=200, "ok", "fail") as result` |
| `fields` | `\| fields user, ip, status` |
| `fields -` | `\| fields -_raw` (exclude) |
| `rename` | `\| rename src_ip as client_ip` |
| `tostring` | `\| tostring(count)` |
| `tonumber` | `\| tonumber(latency_str)` |
| `todouble` | `\| todouble(severity) as sev_num` (cast string to float; used for `sec_signal.severity`) |
| `urldecode` | `\| urldecode(url_field)` |
| `replace` | `\| replace(field, "old", "new") as field` |
| `trim` | `\| trim(field)` |
| `substring` | `\| substring(field, 0, 10)` |
| `length` | `\| length(field) as len` |
| `lowercase` / `uppercase` | `\| lowercase(field)` |

## Aggregate Operators

| Operator | Example |
|---|---|
| `count` | `\| count` |
| `count by` | `\| count by src_ip` |
| `count_distinct` | `\| count_distinct(user)` |
| `sum` | `\| sum(bytes) by host` |
| `avg` | `\| avg(latency) by endpoint` |
| `min` / `max` | `\| min(response_time)` — **numeric only**: on a string field they return an empty column with no error (verified 2026-10-08: `max(hostname) by ip` came back blank). To pick one string per group use `first`/`last` after a `sort`. |
| `pct` | `\| pct(latency, 95) as p95` |
| `stddev` | `\| stddev(value)` |
| `values` | `\| values(status) by user` |
| `first` / `last` | `\| last(message) by session` — both honor a preceding `sort`, so they are the string argmax: `\| sort by n desc \| first(user) by ip`. Two different picks in one aggregate: sort by both keys in opposite directions and take `first` for one, `last` for the other (`\| sort by htgts desc, utgts asc \| first(host), last(user) by ip`; verified 2026-10-08). |
| `most_recent` / `least_recent` | `\| withtime status \| most_recent(status_withtime) by user` — requires the prefix-form `withtime <field>` companion (postfix `<field> withtime` is a parse error) |

## Time Operators

| Operator | Example |
|---|---|
| `timeslice` | `\| timeslice 5m` |
| `timeslice` (auto) | `\| timeslice` |
| `time_compare` | `\| timeslice 1h \| count by _timeslice \| compare with timeshift 1d` |

## Sort & Limit

```
| sort by _count desc
| sort by latency asc, user desc
| limit 100
| top 10 src_ip by count
| bottom 5 user by error_count
```

## Additional Operators

### Deduplication & Filtering
| Operator | Example | Description |
|---|---|---|
| `dedup` | `\| dedup user` | Remove duplicate results (optionally by specific fields or consecutively) |
| `filter` | `\| filter "ERROR"` | Filter output based on a child query's criteria |
| `topk` | `\| topk 10 src_ip` | Select top N values from fields and group them |

### Joining & Correlation
| Operator | Example | Description |
|---|---|---|
| `join` | `\| join (subquery) on user_id` | Combine records from two or more data streams |
| `sessionize` | `\| sessionize session_id` | Group related log messages by an extracted value |
| `trace` | `\| trace "session=abc"` | Sophisticated filter to connect related log messages |

### Time-Series & Statistical
| Operator | Example | Description |
|---|---|---|
| `accum` | `\| accum count as running_total` | Cumulative sum of a field |
| `backshift` | `\| backshift(value, 1)` | Compare values as they change over time (shift N rows) |
| `diff` | `\| diff value` | Rate of change in a field between consecutive rows |
| `outlier` | `\| outlier value` | Identify unexpected sequence values that trigger alerts |
| `predict` | `\| predict value 10` | Forecast future values from time-stamped numerical data |
| `fillmissing` | `\| fillmissing interpolation` | Specify groups that should appear in output (fill gaps) |
| `smooth` | `\| smooth value` | Rolling/moving average to reduce random variation |
| `rollingstd` | `\| rollingstd value, 10` | Rolling standard deviation to identify temporal changes |
| `total` | `\| total bytes` | Insert the sum of a field set into every row |

### IP Intelligence & Security
| Operator | Example | Description |
|---|---|---|
| `geoip` | `\| geoip src_ip` | Match IPv4/IPv6 addresses to geographical locations |
| `isPrivateIP` | `\| where isPrivateIP(src_ip)` | Check if IP is private (boolean) |
| `isPublicIP` | `\| where isPublicIP(src_ip)` | Check if IP is public (boolean) |
| `isReservedIP` | `\| where isReservedIP(src_ip)` | Check if IP is reserved per RFC 5735 (boolean) |
| `isValidIP` | `\| where isValidIP(field)` | Validate general IP address format |
| `isValidIPv4` | `\| where isValidIPv4(field)` | Validate IPv4 format |
| `isValidIPv6` | `\| where isValidIPv6(field)` | Validate IPv6 format |
| `threatip` | `\| threatip src_ip` | Correlate IPs with threat intelligence data |
| `ipv4ToNumber` | `\| ipv4ToNumber(src_ip)` | Convert IPv4 from dot-decimal to decimal |
| `CIDR` | `\| CIDR 10.0.0.0/8` | Narrow IPv4 analysis using CIDR notation |

### Lookup Tables & Enrichment
| Operator | Example | Description |
|---|---|---|
| `lookup` | `\| lookup local="threat_feeds" ip as src_ip` | Enrich results from a Sumo-hosted lookup table |
| `lookupContains` | `\| where lookupContains("ip_list", src_ip)` | Boolean — check if key exists in a lookup table |
| `cat` | `\| cat "threat_feeds"` | View contents of a lookup table |
| `save` | `\| save results into "daily_report"` | Save query results to an existing lookup table |

### String, Format & Conversion
| Operator | Example | Description |
|---|---|---|
| `format` | `\| format("%s:%s", host, port) as endpoint` | Format and combine data from parsed fields |
| `formatDate` | `\| formatDate(_messagetime, "yyyy-MM-dd")` | Convert dates to different string formats |
| `concat` | `\| concat(first, " ", last) as full_name` | Join multiple strings/numbers/fields |
| `matches` | `\| where field matches "err*"` | Match string to wildcard or RE2-compliant regex pattern |
| `contains` | `\| where contains(field1, field2)` | Boolean — whether one field's string exists in another |
| `isNull` / `isEmpty` / `isBlank` | `\| where isNull(field)` | Check strings for null, empty, or whitespace states |
| `isNumeric` | `\| where isNumeric(field)` | Check if string is a valid Java number |
| `base64Encode` / `base64Decode` | `\| base64Decode(field)` | Convert between base64 and ASCII |
| `hexToAscii` / `decToHex` / `hexToDec` | `\| hexToAscii(field)` | Hex/decimal/ASCII conversions |
| `hash` | `\| hash(field)` | Obscure data using a cryptographic hash algorithm |
| `luhn` | `\| where luhn(field)` | Validate potential credit card numbers using Luhn's algorithm |
| `transpose` | `\| transpose` | Convert a list into table format |
| `tourl` | `\| tourl(url_field, "Link")` | Assign a short descriptive name to a URL |
| `urlencode` | `\| urlencode(url_field)` | Encode URL into ASCII character set |

### JSON & Arrays
| Operator | Example | Description |
|---|---|---|
| `jsonArrayContains` | `\| where jsonArrayContains(tags, "prod")` | Boolean — check if JSON array contains an item |
| `jsonArraySize` | `\| jsonArraySize(tags) as tag_count` | Get the size of a JSON array |
| `in` | `\| where "prod" in tags` | Boolean — whether a property exists in a specified object |

### Query Metadata Functions
| Function | Example | Description |
|---|---|---|
| `now` | `\| now() as current_time` | Current epoch time in milliseconds |
| `queryStartTime()` | `\| queryStartTime()` | Query execution range start time (ms) |
| `queryEndTime()` | `\| queryEndTime()` | Query execution range end time (ms) |
| `queryTimeRange()` | `\| queryTimeRange()` | Query execution duration (ms) |

### Math & Numeric
| Operator | Example | Description |
|---|---|---|
| `bin` | `\| bin latency into 10` | Assign output results to user-defined bins |
| `num` | `\| num(field) as value` | Convert a field to a double value |
| `eval` | `\| eval bytes / 1024 as kb` | Mathematical expressions on field values |
| `haversine` | `\| haversine(lat1, lon1, lat2, lon2)` | Distance (km) between two coordinate pairs |

> **Note:** `lookup (Classic)` and `save (Classic)` are legacy variants. Use the current versions for new queries.

## Common Patterns

### Error rate by service
```
_sourceCategory=prod/*
| where status >= 400
| timeslice 5m
| count by _timeslice, service
| sort by _timeslice asc
```

### Top IPs by request count
```
_sourceCategory=*/nginx/access
| parse "* - -" as src_ip
| count by src_ip
| sort _count desc
| limit 20
```

### Failed login attempts
```
_sourceCategory=auth
| parse "Failed * for * from *" as method, user, ip
| count by user, ip
| where _count > 5
| sort _count desc
```

### Latency percentiles
```
_sourceCategory=api/gateway
| parse "latency=*ms" as latency
| tonumber(latency)
| pct(latency, 50, 95, 99) as p50, p95, p99
```

### Unique users per hour
```
_sourceCategory=webapp
| json "userId" as user
| timeslice 1h
| count_distinct(user) as unique_users by _timeslice
```

## Scheduled Searches vs Monitors

- **Scheduled searches**: run on a cron schedule, email results. Good for reports.
- **Monitors**: continuous evaluation, alert on threshold breach. Use for alerting.

## Limitations

- Max query length: 15,000 characters
- Max concurrent jobs: 200 per org (API-initiated)
- Max concurrent requests per access key: 10
- Search results pagination: use `offset` and `limit` params on `GET /api/v1/search/jobs/{jobId}/messages` or `/records`
