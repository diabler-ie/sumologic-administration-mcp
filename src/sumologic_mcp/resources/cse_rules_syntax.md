# Cloud SIEM Rules Expression Syntax

> **This reference covers CSE rules syntax** — the language used in rule expressions, tuning expressions, and suppression filters. This is **NOT** the same as the Sumo Logic log search query language. They look similar but have different operators (`LIKE` vs `matches`, `&&` vs `AND`) and different behavior on array fields. See `sumo://reference/query-language` for log search syntax.

Source: https://www.sumologic.com/help/docs/cse/rules/cse-rules-syntax/

**IMPORTANT:** This syntax is used in CSE rule expressions, rule tuning expressions, and suppression filter expressions. It is **NOT** the same as the Sumo Logic log search query language. They share some function names but have different operators and semantics.

---

## Quick Comparison: CSE Rules Syntax vs Log Search Syntax

| Feature | CSE Rules Syntax | Log Search Syntax |
|---|---|---|
| Wildcard matching | `LIKE '%pattern%'` (`%` = any chars, `_` = one char) | `matches "*pattern*"` (`*` = any chars, `?` = one char) |
| Regex | `RLIKE 'java_regex'` | `matches /re2_regex/` |
| String contains | `CONTAINS(field1, field2)` or `field1 CONTAINS 'value'` | `contains(field1, field2)` in `where` clause |
| Logical AND | `&&` or `AND` | `AND` or `and` |
| Logical OR | `||` (both sides must be boolean) | `OR` or `or` |
| Logical NOT | `!` | `NOT` or `!` |
| Field access | `fieldName` or `fields['parsedField']` | `fieldName` (after parse/extract) |
| Comments | `/* block comment */` only | `//` line comments |
| Equality | `=` (null-safe) or `==` (strict type) | `=` |
| Dot notation fields | `srcDevice.ip` (in CSE API responses) | `srcdevice_ip` (lowercase underscore in log search) |

---

## Comparison Operators

| Operator | Description | Notes |
|---|---|---|
| `=` | Equal | Returns false if either side is null |
| `==` | Strict equal | Requires same type |
| `!=` | Not equal | |
| `<` | Less than | Returns false if either operand is null |
| `<=` | Less than or equal | |
| `>` | Greater than | |
| `>=` | Greater than or equal | |

## Logical Operators

| Operator | Description | Notes |
|---|---|---|
| `&&` / `AND` | Logical AND | |
| `||` / `OR` | Logical OR | Both sides must be boolean |
| `!` / `NOT` | Logical NOT | |

## Arithmetic Operators

| Operator | Description |
|---|---|
| `+` | Addition |
| `-` | Subtraction |
| `*` | Multiplication |
| `/` | Floating-point division |

---

## String Operators

### LIKE — Wildcard Pattern Matching

```
http_url_fqdn LIKE '%datadoghq.com'
user_username LIKE 'svc_%'
```

Wildcards:
- `%` — zero, one, or more characters (like `*` in glob)
- `_` — exactly one character (like `?` in glob)

### RLIKE — Java Regex

```
user_username RLIKE '^svc-[a-z]+$'
http_url_fqdn RLIKE '.*\.datadoghq\.com$'
```

Uses Java regular expression syntax (not RE2).

### MATCHES — Wildcard or RE2 Regex

```
fieldName MATCHES 'pattern'
```

Matches a string to a wildcard pattern or RE2 compliant regex.

### CONTAINS — String Containment

```
field1 CONTAINS 'substring'
CONTAINS(field1, field2)
```

Returns true if the second value exists within the first.

**Warning:** The `CONTAINS` operator returns `400 Bad Request` on some Sumo Logic deployments when used in rule tuning expressions. Use `LIKE '%value%'` or `IN (...)` as safer alternatives for cross-deployment compatibility.

### IN — Set Membership

```
srcDevice_ip IN ('10.0.1.1', '10.0.1.2', '10.0.1.3')
action IN ('logon', 'logoff')
```

Returns true if the value matches any item in the list.

### BETWEEN — Range Check

```
severity BETWEEN 5 AND 10
```

---

## Field References

### Normalized Schema Fields (direct access)

```
srcDevice_ip = '10.0.1.1'
user_username = 'admin'
action = 'logon'
severity > 5
```

### Parsed/Custom Fields (via `fields` dictionary)

```
fields['EventType'] = 'UserLogon'
fields['command_line'] LIKE '%powershell%'
```

Use `fields['name']` for any field not in the normalized CSE schema.

**Dot-notation sub-keys** (e.g. `fields['properties.deviceDetail.trustType']`) work as-is — no
bracket-chain or escape gymnastics. Confirmed against Azure JSON parser output (e.g.
NonInteractiveUserSignInLogs records).

**Gotcha — `fields[X]` resolution varies by parser/source family.** A `fields['X']` selector can
silently no-op against records from a parser that doesn't expose `X` in the dictionary the rule
engine sees, even when the field IS present in the underlying record. Observed failure modes:

- Windows Security event sub-keys (e.g. `fields['EventData.TaskName']` for 4698 task names) —
  TE silently fails to suppress. Workaround: many of these fields have a top-level mapped
  equivalent in the CSE record schema (4698 task name lives in the top-level `application`
  field). Use the top-level field instead.
- Parser-ZIP localStanzas output — adding a ZIP line to a system parser to extract sub-keys
  into top-level keys does NOT necessarily make those keys reachable via `fields['X']` at rule
  evaluation time, even when the parser test confirms they're emitted. Fallback: add a CSE
  log-mapping override that explicitly extracts the field into a CSE record field, then
  reference by bare name.

**Verification recipe.** Before committing a TE that anchors on `fields['X']`:

1. In the CSE rule builder, use *Test rule expression against historical records* with your
   selector over a recent window.
2. Compare against a known-resolving baseline expression on the same data (a top-level field
   clause works).
3. Non-zero matches vs. obvious-non-zero baseline → selector resolves. Zero matches against an
   obviously-non-zero baseline → it doesn't resolve; fall back to a top-level field or a log
   mapping override.

Don't generalize from one parser/source to another. If a TE silently fails at the 30d
validation, the `fields[X]` resolution is the first thing to suspect.

---

## Built-in Functions

### String Functions

| Function | Description |
|---|---|
| `length(string)` | Character count (0 if null) |
| `substring(str, start [, end])` | Extract substring |
| `concat(f1, f2 [, f3...])` | Join strings |
| `trim(string)` | Remove leading/trailing whitespace |
| `toLowerCase(string)` | Convert to lowercase |
| `toUpperCase(string)` | Convert to uppercase |
| `contains(field1, field2)` | Function form of string containment check |

### Array Functions

| Function | Description |
|---|---|
| `array_contains(field, 'value')` | Check if array contains value |
| `size(array_field)` | Number of elements |
| `jsonArrayContains(field, "value")` | Alternative array check |
| `jsonArraySize(field)` | Array length |

### IP/Network Functions

| Function | Description |
|---|---|
| `isValidIP(ip)` | Check IPv4 or IPv6 validity |
| `isValidIPv4(ip)` | Check IPv4 validity |
| `isValidIPv6(ip)` | Check IPv6 validity |
| `isPrivateIP(ip)` | Check if private |
| `isPublicIP(ip)` | Check if public |
| `ipv4ToNumber(ip)` | Convert to decimal |
| `compareCIDRPrefix(ip1, ip2, prefix)` | Compare network prefixes |
| `getCIDRPrefix(ip, prefix)` | Extract network prefix |
| `maskFromCIDR(prefix)` | Get subnet mask |

### Type Casting

| Function | Description |
|---|---|
| `int(field)` / `toInt()` | Cast to integer |
| `float(field)` / `toFloat()` | Cast to float |
| `toDouble(field)` | Cast to double |
| `toLong(field)` | Cast to long |
| `num(string)` / `number()` | Cast string to number |

### Validation Functions

| Function | Description |
|---|---|
| `isBlank(string)` | Whitespace, empty, or null |
| `isEmpty(string)` | No characters or whitespace only |
| `isNull(string)` | Null check |
| `isNumeric(string)` | Valid number format |
| `luhn(string)` | Credit card validation |

### Encoding/Decoding

| Function | Description |
|---|---|
| `base64Encode(string)` / `toBase64()` | Encode to base64 |
| `base64Decode(string)` / `fromBase64()` | Decode from base64 |
| `asciiToHex(string)` / `toHex()` | ASCII to hex |
| `hexToAscii(string)` / `fromHex()` | Hex to ASCII |
| `decToHex(string)` | Decimal to hex |
| `hexToDec(string)` | Hex to decimal |
| `urlencode(string)` | URL encode |
| `urldecode(string)` | URL decode |

### Math Functions

| Function | Description |
|---|---|
| `abs(x)` | Absolute value |
| `ceil(x)` / `floor(x)` | Round up / down |
| `round(x [, y])` | Round to N decimal places |
| `sqrt(x)` / `cbrt(x)` | Square / cube root |
| `log(x)` / `log10(x)` | Natural / base-10 logarithm |
| `exp(x)` | e^x |
| `hypot(a, b)` | Pythagorean distance |
| `haversine(lat1, lon1, lat2, lon2)` | Great-circle distance in km |

### Threat Intelligence

```
hasThreatMatch([srcDevice_ip], confidence > 1 AND (type='ipv4-addr' OR type='ipv6-addr'))
```

Parameters:
- `fields` — list of field names to match against threat intel
- `filters` — filter on `confidence`, `indicator`, `source`, `threat_type`, `type`
- `indicators` — `active_indicators` (default), `expired_indicators`, `all_indicators`

### Conditional

```
if(condition, value_if_true, value_if_false)
```

Supports nesting for multi-branch logic.

### HTTP

```
anyHttpHeaderMatches(map_field, regex_string)
```

---

## Literals

### Time suffixes (millisecond-based)
`ns`, `us`, `ms`, `s`, `m`, `h`, `d`, `w`

### Base-1000 suffixes
`k`/`K` (1,000), `M` (1,000,000), `G`/`B` (1,000,000,000), `T`, `P`

### Base-1024 suffixes
`Ki`, `Mi`, `Gi`, `Ti`, `Pi`

### Strings
Escaped double quotes supported: `"\"foo\""` = literal `"foo"`

---

## Common Patterns for Rule Tuning Expressions

### Exclude a domain suffix (all subdomains)
```
http_url_fqdn LIKE '%datadoghq.com'
```

### Exclude specific domains
```
http_url_fqdn IN ('api.datadoghq.com', 'agent-intake.logs.datadoghq.com')
```

### Exclude by source product
```
metadata_product = 'Meraki' AND http_url_tld IN ('o', 'te')
```

### Exclude a CIDR range
```
isPublicIP(srcDevice_ip) AND compareCIDRPrefix(srcDevice_ip, '10.0.0.0', 8)
```

### Exclude by match list membership

**In CSE rule expressions** (this file's syntax):
```
/* CSE rules syntax */
!array_contains(listMatches, 'corporate_egress_ips')
```

**WARNING — In log search queries, the syntax is different:**
```sql
-- Log search syntax (NOT CSE rules syntax)
| where !(listmatches contains "corporate_egress_ips")
```
Do NOT use `!listmatches = '*value*'` in log search queries — it silently fails on array fields. See `sumo://reference/api-gotchas` for details.

### Combine conditions
```
metadata_product = 'Meraki' && http_url_fqdn LIKE '%datadoghq.com'
```
