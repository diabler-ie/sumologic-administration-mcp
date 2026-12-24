# API Response Schemas

Response shapes for all non-search Sumo Logic REST API endpoints. Having these prevents hallucinating field names when parsing results.

All paths are relative to `https://api.{deployment}.sumologic.com/api/`. Authentication: `Authorization: Basic <base64(accessId:accessKey)>`.

---

## Collectors (v1)

### `GET /api/v1/collectors`

```json
{
  "collectors": [
    {
      "collector": {
        "id": 12345,
        "name": "prod-firewall-collector",
        "description": "Collects firewall logs from DMZ",
        "category": "security/firewall",
        "hostName": "fw-collector-01",
        "timeZone": "UTC",
        "collectorType": "Installable",
        "collectorVersion": "22.345-18",
        "lastSeenAlive": 1743508800000,
        "alive": true,
        "ephemeral": false,
        "sourceSyncMode": "UI",
        "cutoffRelativeTime": "-1h",
        "targetCpu": 4,
        "fields": {
          "environment": "production",
          "region": "us-east-1"
        }
      }
    }
  ]
}
```

> **Note:** The collector object is nested inside a `collector` wrapper, which is inside a `collectors` array. This double-nesting is consistent across all collector endpoints.

### `GET /api/v1/collectors/{collectorId}`

Same as above, but the response is:

```json
{
  "collector": {
    "id": 12345,
    "name": "...",
    "...": "..."
  }
}
```

### `GET /api/v1/collectors/{collectorId}/sources`

```json
{
  "sources": [
    {
      "source": {
        "id": 67890,
        "name": "firewall-syslog",
        "category": "security/firewall",
        "hostName": "*",
        "sourceType": "Syslog",
        "protocol": "TCP",
        "port": 5514,
        "paused": false,
        "parser": {
          "parserName": "Palo Alto Systems Firewall",
          "timeZone": "UTC"
        },
        "fields": {
          "_sourceHost": "fw-collector-01"
        },
        "automaticDateParsing": true,
        "multilineProcessingEnabled": true,
        "forceTimeZone": false,
        "cutoffTimestamp": 0,
        "encoding": "UTF-8",
        "filters": [],
        "alive": true
      }
    }
  ]
}
```

> **Note:** Same double-nesting pattern: `sources[].source`.

### Source types and their key fields

| Source Type | Key fields |
|---|---|
| `Syslog` | `protocol`, `port` |
| `LocalFile` | `pathExpression`, `denyList`, `blacklist` |
| `RemoteFile` | `url`, `username`, `password` |
| `HttpLogs` | `url` (the HTTP source endpoint) |
| `AwsS3` | `pathExpression`, `s3Region`, `bucketName`, `scanInterval` |
| `Cloudwatch` | `namespace`, `region`, `metrics` |
| `AwsElb` | `pathExpression` |

---

## Monitors (v1)

> **Note:** There is no flat "list monitors" endpoint and no `/triggered` endpoint. Monitors live in a folder tree — enumerate them by fetching `GET /api/v1/monitors/root` and recursing into children with `contentType: "Folder"`. Triggered monitors are found by walking the tree and filtering child items on `status`.

### `GET /api/v1/monitors/{id}` (folder node — `root` works as the id)

```json
{
  "id": "0000000000ABC100",
  "name": "Monitor",
  "type": "MonitorsLibraryFolder",
  "contentType": "Folder",
  "parentId": "0000000000ABC000",
  "isSystem": true,
  "isMutable": false,
  "createdAt": "2026-01-15T10:00:00.000Z",
  "createdBy": "user@example.com",
  "modifiedAt": "2026-03-20T14:30:00.000Z",
  "modifiedBy": "admin@example.com",
  "children": [
    {
      "id": "0000000000ABC124",
      "name": "High Error Rate",
      "description": "Triggers when error rate exceeds threshold",
      "type": "MonitorsLibraryMonitor",
      "contentType": "Monitor",
      "monitorType": "Logs",
      "parentId": "0000000000ABC100",
      "isDisabled": false,
      "status": ["Critical"],
      "createdAt": "2026-01-15T10:00:00.000Z",
      "createdBy": "user@example.com",
      "modifiedAt": "2026-03-20T14:30:00.000Z",
      "modifiedBy": "admin@example.com"
    },
    {
      "id": "0000000000ABC125",
      "name": "Subfolder",
      "type": "MonitorsLibraryFolder",
      "contentType": "Folder",
      "parentId": "0000000000ABC100",
      "children": []
    }
  ]
}
```

> **Note:** Child monitor items carry `status` as a **list of strings** — e.g. `["Normal"]`, `["Critical"]`, possibly several states at once. A monitor counts as triggered when any of `Critical`, `Warning`, or `MissingData` appears in the list. Do not assume the `{"status": {...}}` object shape here.

### `GET /api/v1/monitors/{monitorId}` (monitor node)

Returns the full monitor definition: the metadata fields above plus `queries` (array of `{"rowId", "query", "queryType"}`), `triggers` (array of trigger condition objects with `triggerType`, `timeRange`, `threshold`, `thresholdType`, `detectionMethod`, etc.), `notifications` (array of `{notification, runForTriggerTypes}`), `playbook`, and `groupNotifications`.

```json
{
  "id": "0000000000ABC124",
  "type": "MonitorsLibraryMonitorResponse",
  "contentType": "Monitor",
  "name": "High Error Rate",
  "monitorType": "Logs",
  "isDisabled": false,
  "queries": [
    {
      "rowId": "A",
      "query": "_sourceCategory=prod/* | where status >= 500 | timeslice 5m | count",
      "queryType": "Logs"
    }
  ],
  "triggers": [
    {
      "triggerType": "Critical",
      "timeRange": "-15m",
      "threshold": 100,
      "thresholdType": "GreaterThan",
      "detectionMethod": "LogsStaticCondition"
    }
  ],
  "notifications": [
    {
      "notification": {
        "connectionType": "Email",
        "recipients": ["ops@example.com"],
        "subject": "Critical: High Error Rate"
      },
      "runForTriggerTypes": ["Critical"]
    }
  ]
}
```

> **Note:** The GET response carries `type: "MonitorsLibraryMonitorResponse"`. A PUT update expects the `*Update` type instead (`MonitorsLibraryMonitorUpdate`) and rejects read-only fields (`id`, `createdAt`, `createdBy`, `modifiedAt`, `modifiedBy`, `contentType`, `isSystem`, `isMutable`, `status`, `warnings`).

---

## Dashboards (v2)

### `GET /api/v2/dashboards`

```json
{
  "data": [
    {
      "id": "dashboard-001",
      "type": "Dashboard",
      "title": "Production Overview",
      "description": "Key metrics for production services",
      "createdAt": "2026-01-15T10:00:00.000Z",
      "createdBy": "user@example.com",
      "modifiedAt": "2026-03-20T14:30:00.000Z",
      "modifiedBy": "admin@example.com",
      "folderId": "folder-xyz",
      "parentId": "folder-xyz"
    }
  ],
  "total": 15,
  "limit": 100
}
```

### `GET /api/v2/dashboards/{dashboardId}`

```json
{
  "id": "dashboard-001",
  "type": "Dashboard",
  "title": "Production Overview",
  "description": "...",
  "panels": [
    {
      "id": 1,
      "key": "panel-1",
      "title": "Error Rate",
      "query": "_sourceCategory=prod/* | where status >= 500 | timeslice 5m | count",
      "queryType": "Logs",
      "visualSettings": {
        "displayType": "line",
        "theme": "light"
      }
    }
  ],
  "variables": [],
  "layout": "Grid",
  "refreshInterval": 300
}
```

---

## Partitions (v1)

### `GET /api/v1/partitions`

```json
{
  "data": [
    {
      "id": "partition-001",
      "name": "security",
      "routingExpression": "_sourceCategory=security/*",
      "retentionPeriod": 90,
      "isPaused": false,
      "indexType": "MetricsAndLogs",
      "complianceReportingEnabled": false,
      "analyticsEnabled": true,
      "partitionFields": ["_sourceCategory", "_sourceName"],
      "createTime": "2026-01-15T10:00:00.000Z",
      "modifiedTime": "2026-03-20T14:30:00.000Z"
    }
  ]
}
```

---

## CSE: Insights

### `GET /api/sec/v1/insights`

```json
{
  "data": {
    "objects": [
      {
        "id": "insight-001",
        "readableId": "INSIGHT-1234",
        "name": "Brute Force Authentication Attempt",
        "status": "new",
        "severity": "HIGH",
        "activityScore": 85,
        "entityCount": 2,
        "signalCount": 15,
        "created": "2026-04-01T12:00:00.000Z",
        "closed": null,
        "assignee": null,
        "resolution": null
      }
    ],
    "total": 42
  }
}
```

### `PUT /api/sec/v1/insights/{insightId}/status`

Request:
```json
{
  "status": "closed",
  "resolution": "False Positive"
}
```

---

## CSE: Signals

### `GET /api/sec/v1/signals/all`

```json
{
  "data": {
    "objects": [
      {
        "id": "signal-001",
        "name": "Brute Force Login",
        "ruleId": "LEGACY-S00042",
        "severity": 8,
        "stage": "Initial Access",
        "entity": {
          "id": "entity-001",
          "type": "_ip",
          "value": "10.0.1.50"
        },
        "created": "2026-04-01T12:00:00.000Z"
      }
    ],
    "total": 120
  }
}
```

---

## CSE: Rules

### `GET /api/sec/v1/rules`

```json
{
  "data": {
    "objects": [
      {
        "id": "LEGACY-S00042",
        "name": "Brute Force Login",
        "ruleType": "threshold",
        "enabled": true,
        "severity": 5,
        "descriptionExpression": "Detects multiple failed auth attempts",
        "expression": "success = false",
        "entitySelectors": [
          {"entityType": "_ip", "expression": "srcDevice_ip"}
        ]
      }
    ],
    "total": 350
  }
}
```

### `PUT /api/sec/v1/rules/{type}/{ruleId}`

Request:
```json
{
  "fields": {
    "severity": 3,
    "name": "Updated Rule Name"
  }
}
```

---

## CSE: Entities

### `GET /api/sec/v1/entities`

```json
{
  "data": {
    "objects": [
      {
        "id": "entity-001",
        "entityType": "_ip",
        "value": "10.0.1.50",
        "name": "10.0.1.50",
        "activityScore": 7,
        "criticality": null,
        "suppressed": false,
        "tags": [],
        "lastSignalTimestamp": "2026-04-01T12:00:00.000Z"
      }
    ],
    "total": 5000
  }
}
```

---

## Pagination Patterns

| API | Pattern |
|---|---|
| **Monitors (v1)** | Walk `children` from `/api/v1/monitors/root` and follow each folder ID |
| **Dashboards (v2)** | Pass `next` as the next request's `token` |
| **Collectors (v1)** | `?limit=100&offset=0` -- no `next` URL in response, must manage offset manually |
| **Partitions (v1)** | Pass `next` as the next request's `token` |
| **CSE offset listings** | `limit` and `offset` with `data.objects` and `data.total`. Check warnings before interpreting absence. |
| **Search results** | `?limit=100&offset=0` for messages/records |

---

## Content Import API (v2) — Scheduled Searches

### `POST /api/v2/content/folders/{folderId}/import`

Request (scheduled search with CSE Signal notification):

```json
{
  "type": "SavedSearchWithScheduleSyncDefinition",
  "name": "My Scheduled Search",
  "description": "Description here",
  "search": {
    "queryText": "_index=sec_record* | ...",
    "defaultTimeRange": "-2h",
    "byReceiptTime": false,
    "viewName": "",
    "viewStartTime": null,
    "queryParameters": []
  },
  "searchSchedule": {
    "cronExpression": "0 */15 * * * ? *",
    "displayableTimeRange": "-2h",
    "parseableTimeRange": {
      "type": "BeginBoundedTimeRange",
      "from": {
        "type": "RelativeTimeRangeBoundary",
        "relativeTime": "-2h"
      },
      "to": null
    },
    "timeZone": "UTC",
    "threshold": {
      "thresholdType": "group",
      "operator": "gt",
      "count": 0
    },
    "notification": {
      "taskType": "CseSignalNotificationSyncDefinition",
      "recordType": "Authentication"
    },
    "scheduleType": "Custom",
    "muteErrorEmails": false,
    "parameters": []
  }
}
```

Response:

```json
{
  "id": "6BF443B60E80137A"
}
```

### `GET /api/v2/content/folders/{folderId}/import/{jobId}/status`

```json
{
  "status": "Success",
  "statusMessage": "id:00000000063F5926",
  "error": null
}
```

> **Note:** `status` can be `InProgress`, `Success`, `PartialSuccess`, or `Failed`. The `statusMessage` on success contains the created content item's ID. The `error` field on failure contains `code`, `message`, and `detail`.

### `GET /api/v2/content/folders/personal`

```json
{
  "id": "000000000612EEF5",
  "name": "Personal",
  "itemType": "Folder",
  "parentId": "...",
  "children": [
    {
      "id": "00000000063F5926",
      "name": "My Scheduled Search",
      "itemType": "Search",
      "createdAt": "2026-04-08T...",
      "modifiedAt": "2026-04-08T..."
    }
  ]
}
```

### `POST /api/v1/connections` (Webhook Connection)

Request:

```json
{
  "type": "WebhookConnection",
  "name": "My Webhook",
  "description": "",
  "url": "https://endpoint.example.com/receiver/v1/http/...",
  "headers": {},
  "defaultPayload": "",
  "webhookType": "Webhook"
}
```

Response:

```json
{
  "id": "0000000000123ABC",
  "type": "WebhookConnection",
  "name": "My Webhook",
  "url": "https://endpoint.example.com/receiver/v1/http/...",
  "headers": {},
  "defaultPayload": "",
  "webhookType": "Webhook",
  "createdAt": "2026-04-08T...",
  "createdBy": "...",
  "modifiedAt": "2026-04-08T...",
  "modifiedBy": "..."
}
```
