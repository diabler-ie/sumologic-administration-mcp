# Cloud SIEM Rules — Complete Reference

Source: https://www.sumologic.com/help/docs/cse/rules/

---

## How Rules Work

A Cloud SIEM (CSE) rule is detection logic that evaluates incoming **normalized records** and fires a **signal** when conditions are met. Signals are clustered by entity into **insights** when activity scores exceed the insight threshold.

**Pipeline:** Records → Rules evaluate → Signals fire → Signals grouped by Entity → Insights created

**IMPORTANT — Rule IDs are NOT portable across instances.** Rule IDs (e.g. `LEGACY-U00001`, `MATCH-S00402`) are auto-assigned by each CSE instance and cannot be specified during creation. The same rule logic may have a different ID on different customer instances if rules were created in a different order or if the LEGACY ID slot was taken by a different rule. When performing multi-instance operations (creating tuning expressions, custom insights, toggling rules), always verify the rule ID maps to the expected rule on each target instance by looking up the rule name, not the ID.

**IMPORTANT — Two Different Languages:**
- **CSE rules syntax** is used for rule expressions, tuning expressions, and suppression filters. It uses `LIKE '%pattern%'`, `RLIKE`, `&&`, `||`, and `fields['name']`.
- **Sumo Logic log search syntax** is used for `_index=sec_record_*` queries in the search UI. It uses `matches "*pattern*"`, `AND`/`OR`, and `where` clauses.
- These are NOT interchangeable. See `sumo://reference/cse-rules-syntax` for the full CSE rules syntax.

---

## Rule Types Summary

There are exactly 6 rule types:

| Type | What Triggers It | Stateful? | Example Use Case |
|---|---|---|---|
| **Match** | A single record matches the expression | No | Critical AWS API call detected |
| **Chain** | 2+ different expressions each matched N+ times within a time window | Yes | 10 failed logins then 1 success in 1 hour |
| **Aggregation** | Up to 6 aggregation conditions met within a time window | Yes | HTTP error rate exceeds 75% in 15 minutes |
| **Threshold** | Same expression matched N+ times within a time window | Yes | 5+ failed logins from same IP in 1 hour |
| **First Seen** | A value is observed that has never been seen before for an entity | Yes | User logs in from a new country |
| **Outlier** | Activity volume deviates from an entity's statistical baseline | Yes | User makes 10x their normal API calls |

**How to choose:** See the Rule Selection Guide at the end of this document.

---

## Rule Statuses

| Status | Meaning | Generating Signals? |
|---|---|---|
| **Active** | Running normally | Yes |
| **Degraded** | Processing problems — automatically removed from execution | No |
| **Disabled** | Manually turned off via UI or API | No |
| **Failed** | Auto-disabled because it exceeded signal limits | No |
| **Pending Baseline** | First Seen or Outlier rule is building its historical baseline | No (until baseline completes) |

**Hard limits that cause auto-disable (Failed status):**
- More than **100,000 signals per hour**
- More than **1,000,000 signals per 24 hours**

To monitor status changes: query `_index=sumologic_audit_events` or `_index=sumologic_system_events`.

---

## Before Writing a Custom Rule

**Step 1: Check built-in rules first.** Built-in rules receive ongoing Sumo Logic updates and benefit from crowd-sourced ML signal scoring that custom rules cannot access. Tuning an existing built-in rule is always preferred over writing a new one.

**Step 2: Identify your data.**
- Check log mappings at: **Cloud SIEM > Cloud SIEM Integrations > Log Mappings**
- Note `metadata_vendor`, `metadata_product`, and `metadata_deviceEventId` values
- Identify which normalized schema fields your source populates

**Step 3: Prototype in Sumo Logic search.**
1. Build test queries using `_index=sec_record_*` (this uses log search syntax)
2. Verify results match expected detections
3. Identify and exclude known false positives
4. When moving to the rules editor: strip `_index`, `where`, and `|` operators — the rules editor uses CSE rules syntax, not log search syntax
5. Use the "Test Rule Expression" button in the rules editor before saving

---

## Common Rule Components

These components are shared across all or most rule types.

### Rule Expression
A boolean expression evaluated against each record. Written in **CSE rules syntax** (NOT log search syntax).

Example:
```
/* CSE rules syntax */
metadata_vendor = 'Amazon AWS' AND metadata_product = 'CloudTrail' AND metadata_deviceEventId = 'AwsApiCall-CreateUserPoolClient'
```

Full syntax reference: `sumo://reference/cse-rules-syntax`

### Tuning Expression
An additional boolean expression written in **CSE rules syntax** (NOT log search syntax) used to **exclude** false positives. When a record matches both the rule expression AND the tuning expression, the signal is suppressed (not generated).

Example — suppress signals for a service account:
```
/* CSE rules syntax */
user_username = 'svc-automation'
```

Tuning expressions are preserved when Sumo Logic updates a built-in rule.

### On Entity
Specifies which record field becomes the signal's entity (e.g., IP address, hostname, username, MAC address). One signal is generated per entity attribute found in the matching record.

### Signal Properties
- **Name**: Display name shown in the signal. Match rules support template variables: `{{field_name}}` and `{{fields['custom_field']}}`
- **Summary**: Brief description of what the rule detects
- **Description**: Detailed explanation (supports markdown links: `[text](url)`)
- **Severity**: Integer from 1 (lowest) to 10 (highest). Can be constant or dynamic.
- **Tags**: Metadata labels including MITRE ATT&CK technique tags. Tags propagate from signals to insights.

### Dynamic Severity
Available for Match and Aggregation rules only. Maps a numeric record field to severity levels:
1. Choose a numeric field from the record
2. Define ordered conditions: `equal to`, `less than`, `greater than`, `between`, `not in the record`
3. Conditions are evaluated top-to-bottom — **first match wins**, remaining conditions are skipped

### Prototype Mode
- Signals ARE generated, but they do NOT contribute to insights and do NOT increment entity Activity Scores
- Purpose: test new rules safely before production deployment
- Toggle on/off via checkbox in the rule editor
- **Recommended:** Always start new custom rules in prototype mode

### Import/Export
Rules can be exported as JSON files and imported into other Cloud SIEM instances.

### Terraform Resources
| Rule Type | Terraform Resource Name |
|---|---|
| Match | `sumologic_cse_match_rule` |
| Chain | `sumologic_cse_chain_rule` |
| Threshold | `sumologic_cse_threshold_rule` |
| Aggregation | `sumologic_cse_aggregation_rule` |
| First Seen | `sumologic_cse_first_seen_rule` |
| Outlier | `sumologic_cse_outlier_rule` |

---

## Match Rule — Detailed Configuration

**What it does:** Fires a signal each time a single record matches the rule expression. Stateless — each record is evaluated independently.

**Configuration fields:**
1. **Rule Expression** (required): Boolean expression defining the match condition
2. **Tuning Expression** (optional): Expression to exclude false positives
3. **On Entity** (required): Record field for signal attribution (IP, hostname, username, etc.)
4. **Signal Name**: Text + optional template variables (`{{field_name}}`, `{{fields['custom_field']}}`)
5. **Summary**: Brief description
6. **Description**: Detailed explanation (supports markdown)
7. **Severity**: Constant (1-10) or Dynamic (field-based mapping with ordered conditions)
8. **Tags**: Metadata labels (e.g., MITRE ATT&CK tags)
9. **Prototype**: Checkbox to enable testing mode
10. **Advanced > Signal Suppression**: Override global signal suppression settings

**When to use Match rules:**
- Detect specific high-value events (root login, critical API call, new admin account)
- Simple 1:1 record-to-signal detection
- When you do NOT need counting, sequencing, or statistical analysis

---

## Chain Rule — Detailed Configuration

**What it does:** Fires a signal when 2 or more different rule expressions are each matched at least N times within a shared time window. Used to detect multi-stage attack patterns.

**Configuration fields:**
1. **Rule Expressions** (required, 2 or more): Each expression has its own minimum match count
2. **Expression Order**:
   - **Any** — expressions can match in any sequence
   - **Exact** — must match in the specified order (limited to exactly 2 expressions when using Exact order)
3. **Time Window** (required): Duration within which all expression thresholds must be met
4. **Group By**: Groups by entity field by default; additional grouping fields can be added
5. **Tuning Expression** (optional): Expression to exclude false positives
6. **On Entity** (required): Record field for signal attribution
7. **Summary**: Brief description
8. **Description**: Detailed explanation (supports markdown)
9. **Severity**: Fixed value, 1-10 scale (dynamic severity is NOT available for Chain rules)
10. **Tags**: Metadata labels
11. **Prototype**: Checkbox for testing mode
12. **Advanced > Signal Suppression**: Override global settings

**When to use Chain rules:**
- Multi-stage attack detection (failed logins followed by successful login)
- Correlated event sequences (account creation then privilege escalation)
- Detecting patterns across multiple distinct event types

**Example — Brute force followed by successful login:**
- Expression 1 (CSE rules syntax): `normalizedAction = 'logon' AND success = false` — matches >= 10
- Expression 2 (CSE rules syntax): `normalizedAction = 'logon' AND success = true` — matches >= 1
- Order: Any
- Window: 1 hour
- Group by: `user_username`

---

## Aggregation Rule — Detailed Configuration

**What it does:** Fires a signal when up to 6 named aggregation conditions are met within a time window. Supports functions like count, sum, avg, min, max.

**Configuration fields:**
1. **Filter Expression** (required): Boolean expression that scopes which records are evaluated
2. **Group By** (required): Fields to group/aggregate by. The entity field is auto-included.
3. **Time Window** (required): Duration for aggregation. Options: 5 minutes to 5 days.
4. **Aggregations** (required, 1 to 6): Each aggregation has:
   - **Name**: A label used to reference this aggregation in the trigger condition (e.g., `bad`, `good`, `total`)
   - **Function**: One of: `avg`, `count`, `count_distinct`, `first`, `last`, `max`, `min`, `sum`
   - **Expression**: The field to aggregate on (must align with the function type)
5. **Trigger Condition** (required): Boolean expression that references aggregation names. Example: `(bad / (good + bad)) * 100 > 75`
6. **On Entity** (required): Record field for signal attribution
7. **Summary**: Brief description
8. **Description**: Detailed explanation (supports markdown)
9. **Severity**: Constant (1-10) or Dynamic (field-based mapping)
10. **Tags**: Metadata labels
11. **Prototype**: Checkbox for testing mode

**When to use Aggregation rules:**
- Ratio-based detection (error rate exceeds a percentage)
- Multi-metric correlation (high distinct IPs AND high event count)
- Complex conditional logic combining multiple aggregated values

**Example — High HTTP error rate (all expressions use CSE rules syntax):**
- Filter: `!isNull(http_response_statusCode)`
- Aggregation "good": function=`count`, expression=`http_response_statusCode < 400`
- Aggregation "bad": function=`count`, expression=`http_response_statusCode >= 400`
- Trigger condition: `(bad / (good + bad)) * 100 > 75`
- Window: 15 minutes

---

## Threshold Rule — Detailed Configuration

**What it does:** Fires a signal when the same rule expression matches at least N times within a time window. Simpler than Aggregation rules — just counts matching records.

**Configuration fields:**
1. **Rule Expression** (required): Boolean expression
2. **Threshold** (required): Minimum number of matching records needed to fire
3. **Time Window** (required): Duration for accumulating matches
4. **Count Distinct** (optional): If enabled, only counts records with distinct values in a specified field (instead of counting all matches)
5. **Group By**: Additional grouping fields beyond the entity. Signal fires only when group count exceeds threshold.
6. **On Entity** (required): Record field for signal attribution
7. **Summary**: Brief description
8. **Description**: Detailed explanation (supports markdown)
9. **Severity**: Fixed value, 1-10 scale (dynamic severity is NOT available for Threshold rules)
10. **Tags**: Metadata labels
11. **Prototype**: Checkbox for testing mode
12. **Advanced > Signal Suppression**: Override global settings

**IMPORTANT:** Threshold rules do NOT support custom signal names. Signals automatically use the rule name.

**When to use Threshold rules:**
- Volume-based detection (5+ failed logins in 1 hour)
- Repeated activity detection (20+ denied firewall connections)
- Simple count thresholds (use Aggregation rules for ratios or multi-metric conditions)

**Example — Brute force detection:**
- Expression (CSE rules syntax): `normalizedAction = 'logon' AND success = false`
- Threshold: 10 matches
- Window: 5 minutes
- Group by: `srcDevice_ip`

---

## First Seen Rule — Detailed Configuration

**What it does:** Fires a signal when a value is observed for the first time for a given entity, based on a historical baseline of previously seen values.

**How it works:**
1. CSE builds a baseline of observed values for a specified field, grouped by entity
2. When a new (never-before-seen) value appears, a signal fires
3. The baseline is built over a configurable **Baseline Window** (lookback period)
4. A **Retention Window** controls how long values stay in the baseline
5. Signals fire immediately while history is being built (CSE uses whatever history is available)

**Configuration fields:**
1. **Match Expression** (required): Filter that scopes which records are evaluated
2. **"First Seen" Field** (required): The field whose new values trigger the signal (e.g., `srcDevice_ip`, `srcDevice_ip_countryCode`)
3. **"For" Field / Entity** (required): Values are tracked per this entity (e.g., per `user_username`)
4. **Baseline Window** (required): How far back CSE looks to determine what has been seen before (e.g., 14 days, 30 days)
5. **Retention Window** (required): How long observed values are retained in the baseline
6. **On Entity** (required): Record field for signal attribution
7. **Summary**: Brief description
8. **Description**: Detailed explanation (supports markdown)
9. **Severity**: Fixed value, 1-10 scale
10. **Tags**: Metadata labels
11. **Prototype**: Checkbox for testing mode

**IMPORTANT:** First Seen rules do NOT have a count threshold. A single new observation triggers the signal.

**IMPORTANT:** Changing the rule configuration resets the baseline. Plan changes carefully.

**When to use First Seen rules:**
- Login from new IP, country, or device for a user
- New admin account creation
- First access to a sensitive resource
- Any "never seen this before" behavioral detection

**Best practices:**
- Use meaningful entity groupings (new IPs *per user*, not globally)
- Set baseline window to at least 30 days for user behavior patterns
- Add tuning expressions to exclude known noisy values (service accounts, scanners)

---

## Outlier Rule — Detailed Configuration

**What it does:** Fires a signal when the volume of activity for an entity deviates significantly from its historical baseline, using standard deviation.

**How it works:**
1. CSE computes a rolling mean (μ) and standard deviation (σ) of activity counts per entity over the Baseline Window
2. Signal fires when: `observed_count > μ + (N × σ)` where N is the configured deviation threshold
3. The **Floor Value** sets a minimum absolute count — if observed count is below the floor, the outlier check is skipped entirely (prevents false positives from near-zero baselines)

**Configuration fields:**
1. **Match Expression** (required): Filter that scopes which records are evaluated
2. **Aggregation** (required): What to measure (e.g., `count()`, `count_distinct(dstDevice_ip)`)
3. **Group By / Entity** (required): Field defining entity scope (e.g., `user_username`, `srcDevice_ip`)
4. **Baseline Window** (required): Historical period for computing mean and standard deviation (e.g., 30 days)
5. **Aggregation Window** (required): The current time window being evaluated for the outlier check (e.g., 1 hour, 24 hours)
6. **Deviation Threshold** (required): Number of standard deviations above the mean required to fire. Higher values = fewer, higher-confidence signals.
7. **Floor Value** (required): Minimum absolute count before the outlier check applies
8. **On Entity** (required): Record field for signal attribution
9. **Summary**: Brief description
10. **Description**: Detailed explanation (supports markdown)
11. **Severity**: Fixed value, 1-10 scale
12. **Tags**: Metadata labels
13. **Prototype**: Checkbox for testing mode

**When to use Outlier rules:**
- Anomalous volume of activity (10x normal API calls)
- Unusual data transfer volumes
- Abnormal authentication attempt counts
- Any "more activity than usual" behavioral detection

**Best practices:**
- Use a 30-day baseline window for most use cases
- Set deviation threshold to 3+ for low noise; 2 for higher sensitivity
- **Always set a floor value** — this prevents false positives when an entity's baseline is near zero (e.g., 0 events normally, 1 event today = infinite deviation without a floor)
- Scope the match expression tightly to keep the statistical model focused
- Sparse data produces unreliable baselines — ensure the entity has sufficient historical volume

---

## Built-In Rules

CSE ships with a library of pre-built detection rules maintained by Sumo Logic.

**Key properties:**
- **Read-only** — you cannot edit the core detection logic
- **Auto-updated** — Sumo Logic pushes detection improvements to all tenants
- **Customizable without editing logic** — via tuning expressions, tailoring (severity/name/tags/entity), or disabling
- **Versioned** — your customizations (tuning expressions, tailored properties) persist through updates

**To modify a built-in rule's logic:** Clone it (creates a new custom rule with a new ID). The clone does NOT receive future Sumo Logic updates.

### Rule ID Prefixes
The rule ID prefix indicates the rule type:

| Prefix | Rule Type |
|---|---|
| `MATCH-S` | Match |
| `CHAIN-S` | Chain |
| `THRESHOLD-S` | Threshold |
| `FIRST-S` | First Seen |
| `OUTLIER-S` | Outlier |
| `AGGREGATION-S` | Aggregation |

### MITRE ATT&CK Coverage
Built-in rules cover all 14 MITRE ATT&CK tactics: Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Exfiltration, Command and Control, Impact, Reconnaissance, Resource Development.

### Prototype Built-In Rules
Some built-in rules ship in **prototype** status. They generate signals but those signals do NOT contribute to insight scoring until the rule is promoted out of prototype.

---

## Normalized Authentication Rules

These are built-in rules that operate on **normalized authentication records**. They fire regardless of the originating log source (Windows AD, Linux PAM, cloud IAM, VPN, SSH, etc.) because all sources map to the same normalized schema.

### Normalized Authentication Fields

| Field | Description | Example Values |
|---|---|---|
| `objectType` | Always `'Authentication'` for auth events | `'Authentication'` |
| `normalizedAction` | Normalized action type | `'logon'`, `'logoff'`, `'create'` |
| `success` | Whether authentication succeeded | `true`, `false` |
| `srcDevice_ip` | Source IP of the auth attempt | `'10.0.1.50'` |
| `dstDevice_ip` | Destination/target device IP | `'10.0.2.10'` |
| `user_username` | Username authenticating | `'jdoe'` |
| `logonType` | Type of logon | `'interactive'`, `'network'`, `'service'` |
| `application` | Service being authenticated to | `'Office 365'`, `'VPN'` |
| `mfa` | Whether MFA was used | `true`, `false` |
| `reason` | Failure reason (if failed) | `'Invalid password'` |

### Detection Categories

| # | Category | Rule Type Used | What It Detects |
|---|---|---|---|
| 1 | Brute Force | Threshold | Multiple failed auths for same user in time window |
| 2 | Password Spray | Threshold | Multiple failed auths across many users from one source IP |
| 3 | Successful Auth After Failures | Chain | N failures followed by a success (successful brute force) |
| 4 | Unusual Location | First Seen | User authenticating from new IP, country, or ASN |
| 5 | Impossible Travel | Match/Aggregation | Auth from geographically distant locations in short time |
| 6 | MFA Anomalies | Match/Threshold | Success without MFA, or multiple MFA failures (fatigue attack) |
| 7 | Privileged Account Usage | Match/First Seen | Admin account auth from unusual source |
| 8 | Off-Hours Auth | Match | Authentication outside normal business hours |

**Why normalization matters:** A single brute-force rule detects attacks across Windows AD, cloud consoles, VPN gateways, and SSH simultaneously — because they all share the same normalized schema with `objectType = 'Authentication'`.

**Prerequisite:** Log parsers must be properly configured to populate normalized fields. If a field is null, rule conditions referencing it will not match.

---

## Normalized Threat Rules

These are built-in rules that fire on records enriched with **threat intelligence** data. During record ingestion, CSE checks record fields against configured threat intel lists and sets boolean flags.

### Threat Intelligence Fields

| Field | Type | Description |
|---|---|---|
| `listMatches` | Array | Names of all threat intel lists that matched any field in the record |
| `threat_name` | String | Threat identifier/name |
| `threat_category` | String | Category: `'malware'`, `'c2'`, `'phishing'`, `'scanner'` |
| `threat_confidence` | Number | Confidence score of the match |
| `threat_indicator_type` | String | Indicator type: `'ip'`, `'domain'`, `'url'`, `'hash'`, `'email'` |
| `srcDevice_ip_isThreat` | Boolean | `true` if source IP matched any threat intel list |
| `dstDevice_ip_isThreat` | Boolean | `true` if destination IP matched threat intel |
| `dns_queryDomain_isThreat` | Boolean | `true` if DNS query domain matched threat intel |
| `http_url_isThreat` | Boolean | `true` if HTTP URL matched threat intel |
| `file_hash_md5_isThreat` | Boolean | `true` if file MD5 hash matched threat intel |
| `email_sender_isThreat` | Boolean | `true` if email sender matched threat intel |

### Detection Categories
1. **Network communication with threat actors** — `srcDevice_ip_isThreat = true` or `dstDevice_ip_isThreat = true`
2. **DNS to malicious domains** — `dns_queryDomain_isThreat = true`
3. **Malware hash detection** — file hash matches known malware hash list
4. **Phishing indicators** — email sender or URL matches phishing threat intel
5. **C2 communication** — outbound connections to known C2 infrastructure

### Scoping Threat Rules to Specific Lists (CSE rules syntax)
- Match a specific list: `array_contains(listMatches, 'specific_list_name')`
- Filter by confidence: `threat_confidence >= 3`
- The `_isThreat` boolean fields are `true` when ANY threat intel list matches — use `listMatches` for more precise control.

---

## Rule Tuning Expressions

### What They Do
Tuning expressions suppress false positives from a rule **without disabling the rule or modifying its core logic**. They act as an exclusion filter layered on top of the rule.

### How They Work
- A tuning expression is a boolean filter written in CSE rules syntax that is evaluated against records **before** the rule's main expression
- When a record matches a tuning expression (with `exclude=true`), the record is dropped from the rule's input and **no signal is generated**. This is filtering at the rule-evaluation layer, not retroactive suppression of an already-generated signal.
- If a rule has multiple tuning expressions, they are combined with **OR** logic: if ANY tuning expression matches, the record is filtered out
- Tuning expressions are **preserved** when Sumo Logic updates a built-in rule

### Important: Not the Same as the `suppressed` Flag
A signal with `suppressed=true` was **generated** — it just doesn't contribute to the entity's Activity Score or insight creation. Mechanisms that set the `suppressed` flag include the per-rule Signal Suppression Window (see below), insight-driven cooldowns, and automatic noise reduction on high-volume non-escalating entities. None of these are tuning expressions, and none of them prevent signal generation.

When verifying whether a tuning expression is effective, check for the **presence vs. absence** of signals matching the excluded condition — not the value of `suppressed`. A signal that exists at all has passed the TE filter; if your TE was supposed to exclude it, the TE isn't matching it. Common failure modes: field-name drift, value-case mismatches, and UPN-alias variants (e.g., `user@tenant.onmicrosoft.com` vs `user@company.com` — list both forms explicitly).

### Syntax
Tuning expressions use the same syntax as rule expressions. Full reference: `sumo://reference/cse-rules-syntax`

### Examples — Simple (Single-Field)

```
/* CSE rules syntax — do NOT use these patterns in log search queries */

/* Suppress signals from a known scanner IP */
srcDevice_ip = '192.168.1.100'

/* Suppress signals for a specific service account */
user_username = 'svc-backup'

/* Suppress signals from an internal subnet (wildcard) */
srcDevice_ip LIKE '10.%'

/* Suppress signals for multiple known accounts */
user_username IN ('svc-account1', 'svc-account2', 'admin-tool')

/* Suppress signals matching a hostname pattern */
srcDevice_hostname LIKE '%-scanner-%'

/* Suppress signals using a match list (recommended for large sets) */
array_contains(listMatches, 'known_good_ips')
```

### Examples — Compound (Recommended)

Single-field expressions are blanket exclusions — they suppress ALL signals for an entity regardless of context. **Compound expressions are strongly recommended** because they pin the exclusion to the specific behavioral pattern observed, preserving detection of any deviation.

```
/* CSE rules syntax */

/* Suppress backup service account ONLY when targeting known database servers */
user_username = 'svc-inv-Veeam'
AND metadata_deviceEventId = 'Security-4625'
AND dstDevice_hostname LIKE 'PSIEHR1-DBSA%'
/* If this account fails auth to ANY other system, the signal still fires */

/* Suppress EHR app server fleet ONLY for internal Windows auth failures */
srcDevice_hostname LIKE '%EHR1-APES001'
AND metadata_deviceEventId = 'Security-4625'
AND dstDevice_hostname LIKE '%.IDC.PROD'
/* Auth failures to external targets or via non-Windows sources still fire */

/* Suppress a user ONLY when targeting specific reporting servers */
user_username = 'Trina.Scott1'
AND metadata_deviceEventId = 'Security-4625'
AND dstDevice_hostname LIKE 'PSICOM1-SRSS%'
/* If this account fails auth elsewhere (domain controllers, etc.), signal fires */
```

### Anti-Patterns

```
/* BAD: Blanket exclusion — suppresses ALL signals for this host */
srcDevice_hostname LIKE '%EHR1-APES001'

/* GOOD: Compound — only suppresses the known benign pattern */
srcDevice_hostname LIKE '%EHR1-APES001'
AND metadata_deviceEventId = 'Security-4625'
AND dstDevice_hostname LIKE '%.IDC.PROD'

/* BAD: Combining unrelated entities with different behavioral patterns */
user_username IN ('ProEHRUser', 'svc-inv-Veeam')

/* GOOD: Separate expressions with distinct constraints per entity */
/* Expression 1: */
user_username = 'svc-inv-Veeam' AND dstDevice_hostname LIKE 'PSIEHR1-DBSA%'
/* Expression 2: */
user_username = 'ProEHRUser' AND srcDevice_hostname LIKE '%EHR1-APES001'
```

### Scope
- **Rule-level tuning**: Applies to one specific rule only
- **Global tuning**: Applies across multiple rules (see Tailoring Built-In Rules below)

### Best Practices
- **Always use compound expressions** — include at least two AND conditions: the primary entity field plus one or more constraints (event ID, destination host, source host, internal domain)
- **Profile before writing** — query the live environment to understand the entity's exact traffic pattern before drafting an expression. Never write expressions based on entity names alone.
- **Split unrelated entities** — if two entities have different behavioral patterns, create separate expressions with distinct constraints rather than combining with IN
- **Validate escape scenarios** — for every expression, verify that behavioral deviations (new targets, different log sources, unexpected source hosts) would still generate signals
- Name tuning expressions descriptively (e.g., "Suppress-VeeamBackup-to-DBSA-4625")
- Include the business justification in the description field
- **Review every 90 days** — re-run profiling queries to confirm the pattern still holds. Infrastructure changes can invalidate expressions.
- Use match lists (via `array_contains(listMatches, 'list-name')`) when excluding large sets of values
- Track how many tuning expressions a rule accumulates — if it exceeds 5-10, consider adjusting the rule's base expression or threshold instead

---

## Tailoring Built-In Rules

Tailoring lets you customize properties of a built-in rule **without losing automatic updates** from Sumo Logic.

### What Can Be Tailored (Modified)

| Property | Can Tailor? | Notes |
|---|---|---|
| Rule Name (signal display name) | Yes | |
| Severity (1-10) | Yes | Affects insight scoring |
| Tags (including MITRE ATT&CK) | Yes | |
| Entity field | Yes | |
| Suppression duration | Yes | |
| Enabled/Disabled toggle | Yes | |
| Prototype mode | Yes | |
| Core detection logic (expression) | **No** | Must clone the rule instead |

### API Mechanics — Override vs Toggle vs Update

Built-in rules (`ruleSource: "sumo"`) **cannot** be modified via the standard `PUT /sec/v1/rules/{type}/{id}` endpoint — it returns `400 Bad Request` regardless of the payload.

There are two separate APIs for modifying built-in rules:

| Action | Endpoint | Notes |
|---|---|---|
| Change properties (severity, name, tags, entity, suppression, prototype) | `PUT /sec/v1/rules/{type}/{id}/override` | Body: `{"fields": {"score": 5}}`. Partial payload — only specified fields are overridden. |
| Enable/disable the rule | `POST /sec/v1/rules/{id}/toggleEnabled` | Body: `{"enabled": false}`. The `enabled` field is **not** an overridable property — it must go through this endpoint. |

The override endpoint accepts a `fields` object with any combination of: `score`, `name`, `description`, `summaryExpression`, `suppressionWindowSize`, `tags`, `entitySelectors`, `isPrototype`, `groupByFields`, `limit`, `windowSize`. It does **not** accept `enabled` — that returns `400 Bad Request`.

**MCP tools:**
- `override_rule` — uses the `/override` endpoint for property changes
- `toggle_rule_enabled` — uses the `/toggleEnabled` endpoint for enable/disable

### Tailor vs. Clone — When to Use Each

| | Tailor | Clone |
|---|---|---|
| Receives future Sumo Logic updates? | **Yes** | No |
| Can modify core detection logic? | No | **Yes** |
| Can modify severity/name/tags? | Yes | Yes |
| Keeps original rule ID? | Yes | No (gets new ID) |
| **Use when** | Changing config (severity, tags, entity) | Changing detection logic |

### What Happens During Updates
When Sumo Logic updates a built-in rule: the core detection logic is updated, but your tailored properties (severity, name, tags, entity) are preserved and NOT overwritten.

---

## Signal Suppression Window (`suppressionWindowSize`)

### What It Does
Every rule has a suppression window that deduplicates repeat signals for the same (rule, entity) pair. After a signal fires, additional matching records within the window still **generate signals** — those signals are flagged as **"suppressed"** and do **NOT contribute to the entity's Activity Score** (meaning they do not contribute to insight creation or scoring).

### Key Semantics
- **Default is 72 hours (global).** If a rule's `suppressionWindowSize` is `null`/unset, it inherits the global default — typically 72 hours. Null does **NOT** mean "no suppression."
- **Signals are still generated during suppression.** The raw signal count in Sumo Logic does not drop when a suppression window is active. You will still see these signals in the signals list, marked suppressed. Only the *insight contribution* is affected.
- **Per-rule override** is set via the `suppressionWindowSize` field (milliseconds) when creating or updating a rule. Example: `3600000` = 1 hour.
- **Shorter window = more insight contribution.** Repeat signals re-contribute to the activity score sooner. This makes the rule *more responsive* to repeat activity, not quieter.
- **Longer window = less insight contribution.** Repeat signals are suppressed longer before contributing again.

### When to Adjust It
| Goal | Use `suppressionWindowSize`? | Use tuning expression? |
|---|---|---|
| Drop known-noise records entirely (zero signals) | No | **Yes** |
| Reduce raw signal volume | No (signals are still generated) | **Yes** |
| Make the rule more responsive to repeated legitimate activity (shorten dedup) | **Yes — shorter value** | No |
| Reduce insight noise when the same real event repeats (lengthen dedup) | **Yes — longer value** | No |

### Common Misconception
"Adding a 1hr suppression window" sounds like it quiets the rule. It does the opposite of what the name suggests on an already-default-suppressed rule: going from 72hr → 1hr means signals re-contribute to insights **71 hours sooner**. If the goal is to reduce noise, the correct tool is a **tuning expression** (exclude filter), not a shorter suppression window.

---

## Insight Generation and Insight Trainer

### How Insights Are Generated
1. Rules fire **signals** when conditions are met
2. Each signal adds its severity score to the entity's **Activity Score**
3. When an entity's Activity Score reaches the **Insight Threshold** (default: 12), an **Insight** is created
4. Activity scores **decay** over a configurable window (default: 14 days) — older signals contribute less

### Per-Rule Insight Configuration

| Setting | Effect |
|---|---|
| **Contribute to Insights** (default) | Signals from this rule increment the entity's activity score normally |
| **Don't Contribute to Insights** | Signals are generated but do NOT affect the entity's activity score |
| **Generate Insight Directly** | When this rule fires, an Insight is created immediately regardless of activity score threshold |

> **API limitation:** "Generate Insight Directly" is a UI-only toggle. It is not exposed via the CSE REST API or the Terraform provider. To achieve the same effect programmatically, create a **Custom Insight** with a single rule ID — this fires an insight whenever that rule generates a signal on any entity.

### Custom Insights

Custom insights let you define exactly which signals create an insight, instead of relying on the automatic Activity Score threshold. They are configured separately from rules via `/sec/v1/custom-insights`.

**Trigger logic — AND, not OR:** When a custom insight lists multiple rule IDs, signals from **ALL** listed rules must fire on the **same entity** within the detection window for the insight to be created. A single rule firing is not enough.

**Ordered vs. any order:**
- `ordered: false` (default) — all listed rules must fire signals on the same entity, but in any sequence
- `ordered: true` — signals must occur in the exact order the rules are listed

**Key implications:**
- A custom insight with **one** rule ID fires every time that rule generates a signal — functionally equivalent to "Generate Insight Directly"
- A custom insight with **multiple** rule IDs acts like a cross-rule correlation — similar to a Chain rule but at the insight level
- To detect either of two independent conditions, create **separate** custom insights (one per rule), not a single insight with both rule IDs

**`signalMatchStrategy`:** Always `"ENTITY"` — signals are matched per-entity, not globally.

### Insight Trainer (Feedback Loop)
- When closing an Insight, you are prompted for a disposition: **True Positive**, **False Positive**, or **Indeterminate**
- This feedback trains CSE to adjust signal weights and clustering over time
- Consistently providing accurate dispositions improves detection quality
- The trainer may suggest tuning expressions for rules that generate noise
- Feedback from all analysts in the tenant contributes to the model

### Tuning the Insight Threshold
- **Lower threshold** = more Insights generated (higher sensitivity, more noise)
- **Higher threshold** = fewer Insights generated (lower sensitivity, may miss threats)
- Prototype rules generate signals that do NOT contribute to insight scores — safe for testing

---

## Rule Selection Guide

Use this table to choose the right rule type for your detection need:

| I want to detect... | Use This Rule Type | Key Configuration |
|---|---|---|
| A specific event occurred once | **Match** | Expression matching the event |
| Same event happened N+ times | **Threshold** | Count threshold + time window |
| A sequence of different events | **Chain** | 2+ expressions + order + time window |
| A metric/ratio exceeds a threshold | **Aggregation** | Aggregation functions + trigger condition |
| Something never seen before | **First Seen** | Baseline field + entity + baseline window |
| Abnormally high volume of activity | **Outlier** | Baseline window + deviation threshold + floor value |

---

## Quick Reference: Metadata Fields for Rule Expressions

These fields identify the data source in rule expressions:

| Field | Description | Example Values |
|---|---|---|
| `metadata_vendor` | Company that makes the data source | `'Amazon AWS'`, `'Microsoft'`, `'Palo Alto Networks'` |
| `metadata_product` | Product name | `'CloudTrail'`, `'Office 365'`, `'Firewall'` |
| `metadata_deviceEventId` | Vendor-specific event type | `'AwsApiCall-CreateUser'`, `'4625'` |

## Quick Reference: Match Lists and Threat Intel in Rule Expressions

> All examples below use **CSE rules syntax**. In log search queries, use `| where !(listmatches contains "list-name")` instead.

**Match Lists** — check if a record matched a named match list:
```
/* CSE rules syntax */
array_contains(listMatches, "list-name")
```

**Threat Intel** — check if a record has a threat intelligence match:
```
/* CSE rules syntax */
hasThreatMatch([srcDevice_ip, dstDevice_ip], confidence > 1 AND type = 'ipv4-addr')
```
Parameters for `hasThreatMatch`:
- `fields`: list of record fields to check against threat intel
- `filters`: filter on `confidence`, `indicator`, `source`, `threat_type`, `type`
- `indicators`: `active_indicators` (default), `expired_indicators`, `all_indicators`
