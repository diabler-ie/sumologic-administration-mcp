# Script Actions Reference

Script Action sources on Installed Collectors let a scheduled search trigger a local script on a remote server when an alert condition is met. This is the mechanism for Sumo-driven automated response (e.g., disabling an AD account when a honeypot is triggered).

## Architecture

```
Scheduled Search (fires on cron) 
  → Alert sent to Collector
    → Collector runs: commands[0] <scriptFile> <alertFile>
      → Script stdout captured as log messages under the Script Action source
```

## Setup Checklist

### 1. Enable script actions on the collector

Add to the collector's `config/user.properties` file on disk:

```
enableActionSource=true
```

Then restart the collector service (`Restart-Service -Name sumo-collector` on Windows).

**Critical:** The property name is `enableActionSource`, NOT `enableScriptAction`. The API exposes a field called `enableScriptAction` on the collector object, but the collector reads `enableActionSource` from `user.properties` at startup. Using the wrong name is silently ignored — the collector will reject script execution with: "This collector is configured to disable Script Action, reject this search result."

### 2. Create the Script Action source

Create a source of type `Alert` on the collector. Key fields:

- **`commands`**: Must contain ONLY the executable path. No arguments. The collector passes `commands[0]` directly to Java's `ProcessBuilder` as the program name. `ProcessBuilder` does NOT split on spaces — it treats the entire string as the executable filename. If you include arguments (e.g., `powershell -ExecutionPolicy Bypass -File`), it tries to find a program literally named `powershell -ExecutionPolicy Bypass -File`, which fails with `CreateProcess error=2` (file not found).
  
  Correct: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`  
  Wrong: `powershell -ExecutionPolicy Bypass -File`  
  Wrong: `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe -ExecutionPolicy Bypass -File`

- **`file`**: Path to the script file (e.g., `C:\Scripts\DisableAdmin.ps1`). The collector passes this as the first argument to the executable.

The collector constructs and runs: `<commands[0]> <file> <alertFile.txt>`

**⚠️ Alert file path contains spaces.** The alert file lives at `C:\Program Files\Sumo Logic Collector\alerts\<uuid>.txt`. The collector passes this path **unquoted** to the script. On Windows, PowerShell splits on the space in "Program Files", so the script receives multiple positional arguments instead of one path. See **Script Patterns** below for how to handle this.

### 3. Create the scheduled search

Create a scheduled search with `notification_type="script_action"` and the Script Action source's ID. The search fires on its cron schedule, and when the threshold condition is met, the collector runs the script.

**Critical:** If the script reads fields from the alert JSON (dynamic response), the scheduled search query **must output those fields**. The alert's `queryResults` array contains only the fields produced by the query's aggregation. Field names are lowercased in the JSON, but PowerShell property access is case-insensitive. For example, if the script reads `$r.AccountName`, the query must produce `AccountName` via extraction or alias (e.g., `| "breakglass_admin" as AccountName | count by AccountName` or `| json field=_raw "EventData.SubjectUserName" as AccountName | count by AccountName`).

### 4. Add observability — collector log source

Create a **Local File source** on the same collector to ingest the collector's own logs into Sumo. This is essential for troubleshooting — without it, you're blind to what the collector is doing.

- **Path expression**: `C:\Program Files\Sumo Logic Collector\logs\collector.log*` (Windows) or `/opt/SumoCollector/logs/collector.log*` (Linux)
- **Source category**: `/sumo/collector` or similar
- **Timestamp**: Collector logs use a `GMT-04:00` suffix that Sumo's auto-parser handles poorly. Set `forceTimeZone=true` and `timeZone` to the collector's local timezone (e.g., `America/New_York`) to avoid logs appearing hours behind.

### 5. Add stdout to the script

The script's stdout is captured by the collector and sent to Sumo under the Script Action source name. Always include `Write-Output` (PowerShell) or `echo` (bash) so you can verify execution in Sumo:

```powershell
try {
    Disable-ADAccount -Identity "breakglass_admin"
    Write-Output "SUCCESS: Disabled breakglass_admin at $(Get-Date)"
} catch {
    Write-Output "ERROR: $_"
}
```

Search for script output with: `_source="<Script Action Source Name>"`

## Script Patterns

### Handling the alert file path (space in "Program Files")

The collector writes alert files to `C:\Program Files\Sumo Logic Collector\alerts\<uuid>.txt` and passes the path as the second positional argument — **unquoted**. PowerShell splits on the space, so a script with `param($ScriptFile, $AlertFile)` receives:

- `$ScriptFile` = `C:\Scripts\DisableAdmin.ps1` (correct)
- `$AlertFile` = `C:\Program` (broken — first fragment)
- Extra positional args = `Files\Sumo`, `Logic`, `Collector\alerts\<uuid>.txt`

Use `ValueFromRemainingArguments` to capture all fragments and rejoin them:

```powershell
param(
    [Parameter(ValueFromRemainingArguments)]
    [string[]]$AlertFileParts
)
$AlertFile = $AlertFileParts -join ' '
```

This works because the script file path (first argument) is consumed by position 0 in `ProcessBuilder`, so the alert file fragments are the only remaining arguments.

### Pattern 1: Hardcoded target (simple)

The scheduled search detects the condition; the script always performs the same action regardless of which records matched. The query only needs to produce *any* result to trigger the alert.

```powershell
param(
    [Parameter(ValueFromRemainingArguments)]
    [string[]]$AlertFileParts
)
try {
    Disable-ADAccount -Identity "breakglass_admin"
    Write-Output "SUCCESS: Disabled breakglass_admin at $(Get-Date)"
} catch {
    Write-Output "ERROR: $($_.Exception.Message)"
}
```

Example query: `_sourceCategory=/prod/servers/windows breakglass_admin NOT (eventID=4725 AND "HQDC-02$") | count`

### Pattern 2: Dynamic target from alert JSON

The scheduled search extracts a field (e.g., `AccountName`) and the script reads it from the alert's `queryResults` array to act on each result row. This lets one script handle any account, host, or entity.

**The query must output the field the script reads.** `queryResults` contains only the fields produced by the query's aggregation (field names are lowercased). If the script reads `$r.AccountName`, the query must produce `AccountName`:

```
_source="Canary FIM" _collector="HQFILE01"
| json field=_raw "EventData.SubjectUserName" as AccountName
| where !(AccountName matches "*$")
| count by AccountName
```

Script:

```powershell
param(
    [Parameter(ValueFromRemainingArguments)]
    [string[]]$AlertFileParts
)
$AlertFile = $AlertFileParts -join ' '
try {
    $raw = Get-Content -Path $AlertFile -Raw -ErrorAction Stop
    $alert = $raw | ConvertFrom-Json -ErrorAction Stop
} catch {
    Write-Output "ERROR reading alert file: $($_.Exception.Message)"
    exit 1
}
$results = @()
if ($alert.queryResults) {
    $results = @($alert.queryResults)
} else {
    Write-Output "WARNING: queryResults is null or empty"
    Write-Output "Alert properties: $($alert.PSObject.Properties.Name -join ', ')"
}
foreach ($r in $results) {
    $acct = $r.AccountName
    if ($acct) {
        try {
            Disable-ADAccount -Identity $acct -ErrorAction Stop
            Write-Output "SUCCESS: Disabled $acct at $(Get-Date)"
        } catch {
            Write-Output "ERROR disabling ${acct}: $($_.Exception.Message)"
        }
    } else {
        Write-Output "WARNING: AccountName is null for row: $($r | ConvertTo-Json -Compress)"
    }
}
Write-Output "Script finished at $(Get-Date)"
```

**Important:** `queryResults` is already a parsed JSON array — do NOT apply a second `ConvertFrom-Json`. The alert file properties are: `queryResults, resultsEndAt, resultsStartAt, runAs, searchName, searchQuery, searchUrl, sessionId`.

### Sharing a script action source across multiple pipelines

A single Script Action source can serve multiple scheduled searches — each search points to the same source ID but triggers different alert files. The collector queues and runs them independently. The `file` field on the source determines which script runs, so if multiple pipelines need different scripts, create separate Script Action sources.

If all pipelines use the same script (e.g., a dynamic disable script that reads `AccountName` from the alert), one source with one script works for all of them.

## Troubleshooting

### Script not executing

Check the collector logs for these messages:

| Log message | Meaning |
|---|---|
| `This collector is configured to disable Script Action` | `enableActionSource=true` not in user.properties, or collector not restarted after adding it |
| `Starting blade: <sourceId>:'<sourceName>'` | Script action source is being activated — plumbing works |
| `CreateProcess error=2` | Executable not found — `commands[0]` contains arguments or the path is wrong |
| `Script returned with 0` | Script executed successfully |
| `Script didn't finish when next run is up` | Script took longer than the polling interval — usually harmless, check the return code in the next log line |

### `alive: false` on script action source

Normal. Script Action sources (type `Alert`) show `alive: false` when idle. This is not an error — the source activates only when an alert arrives.

### No stdout in Sumo

The script must write to stdout (`Write-Output` in PowerShell, `echo` in bash). `Write-Host` does NOT produce stdout — it writes to the console only.

## Useful searches

```
# Script action execution logs
_sourceCategory=/sumo/collector "AlertScript" OR "ScriptInput"

# Script stdout/output  
_source="<Script Action Source Name>"

# Script action errors
_sourceCategory=/sumo/collector "CreateProcess error" OR "Script Action" "error"
```
