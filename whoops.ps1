# Cybersecurity Incident Timeline Generator
# Converts CSV incident data to animated HTML visualization
# Supports two scenarios:
#   1. External threat actor compromising perimeter device (IsInitialAccess=TRUE)
#   2. Internal beachhead downloading malicious payload from external host
#
# Proxied activity:
#   If LateralMovementMethod matches -ProxyPattern (default: "proxy", case-insensitive),
#   e.g. "ProxyThroughSource" or "RDP (ProxyThroughSource)", the event is flagged as proxied.
#   The animation then shows the attacker operating from External, tunnelling through
#   SourceHost to reach DestinationHost.

param(
    [Parameter(Mandatory=$true)]
    [string]$CsvPath,

    [Parameter(Mandatory=$false)]
    [string]$OutputPath = "incident_timeline.html",

    [Parameter(Mandatory=$true)]
    [string]$TemplatePath,

    [Parameter(Mandatory=$false)]
    [string]$IncidentTitle = "Cybersecurity Incident Timeline",

    # Regex matched against LateralMovementMethod to flag proxied events
    [Parameter(Mandatory=$false)]
    [string]$ProxyPattern = "proxy"
)

# Converts data to JSON that is safe to drop inside an HTML <script> block.
function ConvertTo-SafeJson {
    param($InputObject)
    $json = ConvertTo-Json -InputObject $InputObject -Compress -Depth 10
    if ([string]::IsNullOrEmpty($json)) { return 'null' }
    # Stop any "</script>" (or similar) in the data from closing the script block early,
    # and escape line/paragraph separators that older browsers reject in JS strings.
    return $json.Replace('</', '<\/').
                 Replace([string][char]0x2028, '\u2028').
                 Replace([string][char]0x2029, '\u2029')
}

# Validate input file
if (-not (Test-Path $CsvPath)) {
    Write-Error "CSV file not found: $CsvPath"
    exit 1
}

if (-not (Test-Path $TemplatePath)) {
    Write-Error "Template file not found: $TemplatePath"
    exit 1
}

Write-Host "Reading CSV data..." -ForegroundColor Cyan
$incidentData = @(Import-Csv $CsvPath)

if ($incidentData.Count -eq 0) {
    Write-Error "CSV contains no rows: $CsvPath"
    exit 1
}

# Validate CSV structure
$requiredColumns = @(
    'Timestamp', 'SourceHost', 'DestinationHost', 'Action',
    'LateralMovementMethod', 'ToolsUsed', 'FilesInvolved',
    'Details', 'MitreAttackID', 'MitreAttackTechnique',
    'PerimeterDevice', 'IsInitialAccess'
)

$csvColumns = $incidentData[0].PSObject.Properties.Name
$missingColumns = @($requiredColumns | Where-Object { $_ -notin $csvColumns })

if ($missingColumns.Count -gt 0) {
    Write-Error "Missing required columns: $($missingColumns -join ', ')"
    exit 1
}

Write-Host "Processing incident data..." -ForegroundColor Cyan

# Trim stray spaces/line breaks from every cell so host names match exactly
foreach ($row in $incidentData) {
    foreach ($prop in $row.PSObject.Properties) {
        if ($prop.Value -is [string]) { $prop.Value = $prop.Value.Trim() }
    }
}

# Drop fully blank rows (common at the bottom of Excel exports)
$incidentData = @($incidentData | Where-Object { $_.Timestamp -and ($_.SourceHost -or $_.DestinationHost) })

# Sort events by timestamp
$incidentData = @($incidentData | Sort-Object { [datetime]$_.Timestamp })

# Determine attack scenario
$firstEvent = $incidentData[0]
$attackScenario = "unknown"

if ($firstEvent.SourceHost -eq "External" -and $firstEvent.IsInitialAccess -eq "TRUE") {
    $attackScenario = "external_to_perimeter"
    Write-Host "Detected Scenario: External Threat Actor -> Perimeter Device" -ForegroundColor Yellow
} elseif ($firstEvent.DestinationHost -eq "External" -or
          ($firstEvent.SourceHost -ne "External" -and $firstEvent.IsInitialAccess -eq "TRUE")) {
    $attackScenario = "internal_to_external"
    Write-Host "Detected Scenario: Internal Beachhead -> External Malicious Host" -ForegroundColor Yellow
} else {
    Write-Host "Detected Scenario: Standard Lateral Movement" -ForegroundColor Yellow
}

# Extract perimeter devices (only for external_to_perimeter scenario)
$perimeterDevices = @()
if ($attackScenario -eq "external_to_perimeter") {
    $perimeterDevices = @($incidentData |
        Where-Object { $_.PerimeterDevice -and $_.IsInitialAccess -eq "TRUE" } |
        Select-Object -ExpandProperty PerimeterDevice -Unique)

    Write-Host "Found $($perimeterDevices.Count) perimeter devices" -ForegroundColor Green
}

# Extract unique INTERNAL hosts only
# Exclude: External, and any host that is ONLY a perimeter device in initial access
$allHosts = @()

foreach ($row in $incidentData) {
    # Add source if it's internal
    if ($row.SourceHost -and
        $row.SourceHost -ne "External" -and
        $row.SourceHost -notin $perimeterDevices) {
        $allHosts += $row.SourceHost
    }

    # Add destination if it's internal
    # For external_to_perimeter: Don't add destination if it's the initial access perimeter device
    if ($row.DestinationHost -and
        $row.DestinationHost -ne "External") {

        $isInitialPerimeterHit = ($attackScenario -eq "external_to_perimeter" -and
                                  $row.IsInitialAccess -eq "TRUE" -and
                                  $row.DestinationHost -eq $row.PerimeterDevice)

        if (-not $isInitialPerimeterHit -and $row.DestinationHost -notin $perimeterDevices) {
            $allHosts += $row.DestinationHost
        }
    }
}

# Get unique hosts and sort
$allHosts = @($allHosts | Select-Object -Unique | Sort-Object)

Write-Host "Found $($allHosts.Count) unique internal hosts" -ForegroundColor Green

# Identify beachhead host (for internal_to_external scenario)
$beachheadHost = ""
if ($attackScenario -eq "internal_to_external") {
    $beachheadHost = $firstEvent.SourceHost
    Write-Host "Beachhead host: $beachheadHost" -ForegroundColor Yellow
}

# Build timeline events for JavaScript
$timelineEvents = @()
$eventId = 0
$proxiedCount = 0

foreach ($row in $incidentData) {
    $isProxied = [bool]($row.SourceHost -and
                        $row.SourceHost -ne "External" -and
                        $row.LateralMovementMethod -match $ProxyPattern)
    if ($isProxied) { $proxiedCount++ }

    $eventObj = @{
        id              = $eventId++
        timestamp       = $row.Timestamp
        sourceHost      = $row.SourceHost
        destinationHost = $row.DestinationHost
        action          = $row.Action
        lateralMovement = $row.LateralMovementMethod
        tools           = $row.ToolsUsed
        files           = $row.FilesInvolved
        # No manual escaping: ConvertTo-Json handles quotes, backslashes and line breaks
        details         = $row.Details
        mitreId         = $row.MitreAttackID
        mitreTechnique  = $row.MitreAttackTechnique
        perimeterDevice = $row.PerimeterDevice
        isInitialAccess = [bool]($row.IsInitialAccess -eq "TRUE")
        isProxied       = $isProxied
    }
    $timelineEvents += $eventObj
}

if ($proxiedCount -gt 0) {
    Write-Host "Found $proxiedCount proxied event(s) (LateralMovementMethod matches '$ProxyPattern')" -ForegroundColor Green
}

# Convert to JSON (always arrays, safe for <script>)
$hostsJson     = ConvertTo-SafeJson -InputObject @($allHosts)
$perimeterJson = ConvertTo-SafeJson -InputObject @($perimeterDevices)
$eventsJson    = ConvertTo-SafeJson -InputObject @($timelineEvents)
$scenarioJson  = ConvertTo-SafeJson -InputObject ([string]$attackScenario)
$beachheadJson = ConvertTo-SafeJson -InputObject ([string]$beachheadHost)

# Read template
Write-Host "Loading HTML template..." -ForegroundColor Cyan
$template = Get-Content $TemplatePath -Raw -Encoding UTF8

# Calculate timeline duration
$firstTime = [datetime]$incidentData[0].Timestamp
$lastTime  = [datetime]$incidentData[-1].Timestamp
$totalMinutes = [math]::Ceiling(($lastTime - $firstTime).TotalMinutes)

$safeTitle = [System.Net.WebUtility]::HtmlEncode($IncidentTitle)

# Replace placeholders.
# .Replace() is used instead of -replace so "$" in data (C$, ADMIN$, IPC$) is never
# treated as a regex substitution token.
# Quoted variants are replaced first so older templates ('{{ATTACK_SCENARIO}}') still work.
$html = $template.
    Replace("'{{ATTACK_SCENARIO}}'", $scenarioJson).
    Replace("'{{BEACHHEAD_HOST}}'",  $beachheadJson).
    Replace('{{ATTACK_SCENARIO}}',   $scenarioJson).
    Replace('{{BEACHHEAD_HOST}}',    $beachheadJson).
    Replace('{{HOSTS_DATA}}',        $hostsJson).
    Replace('{{PERIMETER_DEVICES}}', $perimeterJson).
    Replace('{{TIMELINE_EVENTS}}',   $eventsJson).
    Replace('{{INCIDENT_TITLE}}',    $safeTitle).
    Replace('{{TOTAL_DURATION}}',    $totalMinutes.ToString()).
    Replace('{{START_TIME}}',        $firstTime.ToString("yyyy-MM-dd HH:mm:ss")).
    Replace('{{END_TIME}}',          $lastTime.ToString("yyyy-MM-dd HH:mm:ss"))

# Warn about anything left unreplaced (would break the page)
$leftover = [regex]::Matches($html, '\{\{[A-Z_]+\}\}') | ForEach-Object { $_.Value } | Select-Object -Unique
if ($leftover) {
    Write-Warning "Unreplaced placeholders in output: $($leftover -join ', ')"
}

# Write output
Write-Host "Generating HTML output..." -ForegroundColor Cyan
$html | Out-File -FilePath $OutputPath -Encoding UTF8

# Generate summary statistics
$stats = @{
    AttackScenario        = $attackScenario
    TotalEvents           = $incidentData.Count
    UniqueInternalHosts   = $allHosts.Count
    PerimeterDevices      = $perimeterDevices.Count
    BeachheadHost         = if ($beachheadHost) { $beachheadHost } else { "N/A" }
    TimeSpan              = "$totalMinutes minutes"
    UniqueMitreTechniques = @($incidentData | Select-Object -ExpandProperty MitreAttackID -Unique | Where-Object { $_ }).Count
    LateralMovements      = @($incidentData | Where-Object { $_.LateralMovementMethod }).Count
    ProxiedEvents         = $proxiedCount
}

Write-Host "`nIncident Timeline Summary:" -ForegroundColor Yellow
Write-Host "=========================" -ForegroundColor Yellow
foreach ($stat in $stats.GetEnumerator() | Sort-Object Name) {
    Write-Host "$($stat.Key): $($stat.Value)" -ForegroundColor White
}

Write-Host "`nData Validation:" -ForegroundColor Yellow
Write-Host "Hosts JSON: $hostsJson" -ForegroundColor Cyan
Write-Host "Perimeter JSON: $perimeterJson" -ForegroundColor Cyan
Write-Host "Events count: $($timelineEvents.Count)" -ForegroundColor Cyan

Write-Host "`nHTML timeline generated successfully!" -ForegroundColor Green
Write-Host "Output file: $OutputPath" -ForegroundColor Green
Write-Host "`nOpen the HTML file in a modern web browser to view the animated timeline." -ForegroundColor Cyan

# Option to open in default browser
$openBrowser = Read-Host "`nOpen in browser now? (Y/N)"
if ($openBrowser -eq 'Y' -or $openBrowser -eq 'y') {
    Start-Process $OutputPath
}
