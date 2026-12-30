<#
    Valystrum Halo2Shell Hunt
    Copyright (c) 2026 Valystrum and contributors. Licensed under the MIT License.
    Log parsing, coverage and reporting are adapted from Valystrum NemesIIS Hunt (MIT, same authors).

.SYNOPSIS
    Valystrum Halo2Shell Hunt - read-only compromise assessment for self-hosted Halo servers (HaloPSA, HaloITSM,
    HaloCRM) after Halo2Shell: CVE-2026-160777 and CVE-2026-160778.

.DESCRIPTION
    Checks the installed Halo version, the SentItems attachment folders, IIS, HTTPERR and exported proxy logs, Windows
    event logs, running processes and connections, and (when a database administrator prepared them) minimised
    exports from the Halo database, against the checks published by Halo and Huntress on 28 December 2026.

    The script changes NOTHING on the system. Its only writes are the report files in -OutDir. It makes no network
    connection, sends no request to Halo, and needs no password, API key or module.

    No findings does not clear the server: the public tool deletes what it created, every name
    in it can be changed, and stage 1 (an administrator API key) leaves no trace on the host outside the web logs and
    the Halo database.

.PARAMETER Since
    Start of the hunt window, local time. Default 2026-11-01, the date Halo uses in its own review queries.

.PARAMETER OutDir
    Folder for the reports. Default: current folder.

.PARAMETER ExitCode
    Set the process exit code (run with powershell.exe -File): 0 no indicators and everything required could be read,
    1 Medium findings or attempts, 2 High findings, 3 coverage gap or partial run, 4 exposed version. Order: 2, 1, 4, 3, 0.

.PARAMETER PrivateIocFile
    Local JSON file with your own SHA-256 indicators: {"sha256": ["<64 hex>", ...]}. Checked on the files in SentItems folders.

.PARAMETER CorrelationMinutes
    Window for linking requests from one client. Default 15 (Halo advises looking ten minutes back).

.PARAMETER Json
    Also write a JSON report next to the CSV.

.PARAMETER JsonLines
    Also write JSON Lines (.jsonl): one finding per line, then one summary line.

.PARAMETER LogPath
    Folders with collected logs (.log, .gz, .zip, and .csv proxy exports, see docs/DEPLOYMENT.md). Read instead of this host's logs.

.PARAMETER OnlyIisLogs
    Only the web log checks.

.PARAMETER ExcludeRule
    Rule IDs to leave out, for example HALO-WEB-005. The report says what was left out, and an exclusion is a coverage gap.

.PARAMETER MaxMinutes
    Run-time budget in minutes (0 = no limit). Steps over budget are skipped and reported as gaps.

.PARAMETER SummaryOnly
    Print only the one-line JSON summary.

.PARAMETER RemediationsExitCode
    Exit code 1 for every result other than 0 (Intune Remediations).

.PARAMETER HaloRoot
    Halo web application folder(s), for example C:\Halo\WebApp. Added to the ones found in the IIS configuration.

.PARAMETER HaloReportsPath
    Halo reports folder(s): the setting in Halo that decides where Attachments\SentItems is.

.PARAMETER HaloEvidencePath
    Folder with the CSV exports described in docs/EVIDENCE-EXPORT.md.

.PARAMETER OfflineOnly
    Do not inspect this computer: only the evidence in -LogPath, -HaloEvidencePath, -HaloRoot and -HaloReportsPath.

.EXAMPLE
    .\Valystrum-Halo2Shell-Hunt.ps1 -HaloReportsPath D:\Halo\Reports -HaloEvidencePath C:\IR\halo-export -OutDir C:\IR
.EXAMPLE
    .\Valystrum-Halo2Shell-Hunt.ps1 -OfflineOnly -LogPath C:\Collected\logs -OutDir C:\IR -Json

.NOTES
    Version:   1.0.0-rc.2
    License:   MIT (see LICENSE)
    Sources:   docs/SOURCES.md
#>
[CmdletBinding()]
param(
    [datetime]$Since = [datetime]'2026-11-01',
    [string]$OutDir = (Get-Location -PSProvider FileSystem).ProviderPath,
    [switch]$ExitCode,
    [string]$PrivateIocFile,
    [ValidateRange(1, 1440)][int]$CorrelationMinutes = 15,
    [switch]$Json,
    [string[]]$LogPath,
    [switch]$OnlyIisLogs,
    [switch]$JsonLines,
    [ValidatePattern('^HALO-[A-Z]+-\d{3}(\s*,\s*HALO-[A-Z]+-\d{3})*$')][string[]]$ExcludeRule,
    [ValidateRange(0, 1440)][int]$MaxMinutes = 0,
    [switch]$SummaryOnly,
    [switch]$RemediationsExitCode,
    [string[]]$HaloRoot,
    [string[]]$HaloReportsPath,
    [string]$HaloEvidencePath,
    [switch]$OfflineOnly
)

$ErrorActionPreference = 'Continue'
if ($SummaryOnly) { $PSDefaultParameterValues = @{ 'Write-Host:InformationAction' = 'Ignore' }; $WarningPreference = 'SilentlyContinue' }
$ScriptStart = Get-Date
$ScriptVersion = '1.0.0-rc.2'   # keep equal to "Version:" above, CITATION.cff and the top entry of CHANGELOG.md (a test checks it)
$ToolName = 'Valystrum Halo2Shell Hunt'

# BEGIN FUNCTIONS (the tests load everything up to END FUNCTIONS)
# ----------------------------------------------------------------- indicators
# Generated from data/indicators.json by tools/Sync-Iocs.ps1 -Write. Do not edit by hand.
# BEGIN GENERATED IOC Catalogue
$CatalogueAsOf = '2026-12-30'
$IocCatalogue = @(
    @{ Id = 'H2S-0001'; Rule = 'HALO-WEB-003'; Type = 'ipv4'; Value = '213.218.161.200' }
    @{ Id = 'H2S-0002'; Rule = 'HALO-WEB-003'; Type = 'ipv4'; Value = '95.139.171.96' }
    @{ Id = 'H2S-0003'; Rule = 'HALO-WEB-003'; Type = 'ipv4'; Value = '69.8.133.250' }
    @{ Id = 'H2S-0004'; Rule = 'HALO-WEB-003'; Type = 'ipv4'; Value = '103.77.192.145' }
    @{ Id = 'H2S-0005'; Rule = 'HALO-WEB-002'; Type = 'user_agent'; Value = 'Halo2Shell' }
    @{ Id = 'H2S-0006'; Rule = 'HALO-WEB-002'; Type = 'user_agent'; Value = 'halo-fp' }
    @{ Id = 'H2S-0007'; Rule = 'HALO-WEB-001'; Type = 'url_path'; Value = '/attachments/sentitems/' }
    @{ Id = 'H2S-0008'; Rule = 'HALO-WEB-005'; Type = 'url_path'; Value = 'api/emailtemplate/preview' }
    @{ Id = 'H2S-0009'; Rule = 'HALO-WEB-004'; Type = 'url_path'; Value = 'api/tickets' }
    @{ Id = 'H2S-0010'; Rule = 'HALO-WEB-004'; Type = 'url_path'; Value = 'api/emailstore' }
    @{ Id = 'H2S-0011'; Rule = 'HALO-WEB-007'; Type = 'url_path'; Value = 'api/kbarticle/vote' }
    @{ Id = 'H2S-0012'; Rule = 'HALO-WEB-006'; Type = 'query_marker'; Value = 'includeallwarnings=true' }
    @{ Id = 'H2S-0013'; Rule = 'HALO-WEB-008'; Type = 'query_marker'; Value = '_importtype' }
    @{ Id = 'H2S-0014'; Rule = 'HALO-WEB-008'; Type = 'query_marker'; Value = 'extra_actions' }
    @{ Id = 'H2S-0015'; Rule = 'HALO-WEB-008'; Type = 'query_marker'; Value = 'sqllookup' }
    @{ Id = 'H2S-0019'; Rule = 'HALO-FILE-001'; Type = 'file_name'; Value = '[tp]-[0-9a-f]{4,}\.rxt' }
    @{ Id = 'H2S-0020'; Rule = 'HALO-FILE-001'; Type = 'file_name'; Value = 'w-[0-9a-f]{4,}\.js' }
    @{ Id = 'H2S-0021'; Rule = 'HALO-FILE-001'; Type = 'file_name'; Value = 'h-[0-9a-f]{4,}\.exe' }
    @{ Id = 'H2S-0022'; Rule = 'HALO-FILE-001'; Type = 'file_name'; Value = 'r-[0-9a-f]{4,}\.ps1' }
    @{ Id = 'H2S-0023'; Rule = 'HALO-FILE-002'; Type = 'file_marker'; Value = 'X-Raven-Child-Config' }
    @{ Id = 'H2S-0033'; Rule = 'HALO-NET-001'; Type = 'network_port'; Value = '4444' }
    @{ Id = 'H2S-0040'; Rule = 'HALO-DB-001'; Type = 'db_marker'; Value = 'HALOPSA operator temporary API key' }
    @{ Id = 'H2S-0042'; Rule = 'HALO-DB-003'; Type = 'db_marker'; Value = 'HALOPSA-OP-' }
    @{ Id = 'H2S-0043'; Rule = 'HALO-DB-003'; Type = 'db_marker'; Value = 'HALOPSA_OP_SQL' }
    @{ Id = 'H2S-0044'; Rule = 'HALO-DB-003'; Type = 'db_marker'; Value = 'RAVEN-WKHTML' }
    @{ Id = 'H2S-0045'; Rule = 'HALO-DB-003'; Type = 'db_marker'; Value = 'RAVEN-PRIVESC' }
    @{ Id = 'H2S-0046'; Rule = 'HALO-DB-003'; Type = 'db_marker'; Value = 'OUTER_PRIVESC' }
    @{ Id = 'H2S-0047'; Rule = 'HALO-DB-003'; Type = 'db_marker'; Value = 'halopsa-lab.invalid' }
    @{ Id = 'H2S-0053'; Rule = 'HALO-WEB-009'; Type = 'url_path'; Value = 'api/setuptabgroup' }
)
# END GENERATED IOC Catalogue
function Get-IocValues([string]$Type, [string]$Rule) { @($IocCatalogue | Where-Object { $_.Type -eq $Type -and (-not $Rule -or $_.Rule -eq $Rule) } | ForEach-Object { $_.Value }) }
function Join-Regex($Values) { (@($Values) | ForEach-Object { [regex]::Escape($_) }) -join '|' }
$ListedIps   = @{}; foreach ($i in $IocCatalogue) { if ($i.Type -eq 'ipv4') { $ListedIps[$i.Value] = $i } }
$ToolUaRx    = Join-Regex (Get-IocValues 'user_agent')
$BodyFieldRx = Join-Regex (Get-IocValues 'query_marker' 'HALO-WEB-008')
$ToolFileRx  = '^(' + ((Get-IocValues 'file_name') -join '|') + ')$'
$ConfigMarker = @(Get-IocValues 'file_marker')[0]
$DbMarkers   = @(Get-IocValues 'db_marker')
$ShellPort   = @(Get-IocValues 'network_port')[0]
$ShellRx     = '^(cmd|powershell|pwsh|cscript|wscript|mshta|rundll32|regsvr32|certutil|bitsadmin|bash)\.exe$'
# A tool script or program named with its folder: \SentItems\<number>\r-<hex>.ps1
$StagedRunRx = '[\\/]SentItems[\\/][^\\/"'']+[\\/][rwh]-[0-9a-f]{4,}\.(ps1|js|exe)'
# The same as something a shell runs: -File <path>, & <path>, /c <path>, or straight after the program
$RunsStagedRx = '(?:\s-f(?:i|il|ile)?\s+|&\s*|\s/[ck]\s+|\.exe["'']?\s+)(?:["''][^"'']*?|[^\s"'']*?)' + $StagedRunRx
$SentImageRx = '[\\/]Attachments[\\/]SentItems[\\/][^"'']*\.(exe|dll|com|scr|bat|cmd)$'
$OddPathRx   = '\\Windows\\Temp\\|\\AppData\\Local\\Temp\\|\\Users\\Public\\|\\SentItems\\|\s-e(nc|ncodedcommand|c)?\s+[A-Za-z0-9+/=]{20,}'

# ----------------------------------------------------------------- versions
$FixedStable = [version]'2.250.115'
$FixedBeta   = [version]'2.264.9'
$BetaStart   = [version]'2.251.0'   # CVE record: from 2.251.0 and below 2.264.9 is affected
function ConvertTo-HaloVersion([string]$Text) {
    if ($Text -match '^\s*v?(\d{1,3})\.(\d{1,5})\.(\d{1,5})(?:\.\d+)?\s*$') { [version]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) }
}
# Affected, Fixed or Unknown. Channel is optional; a channel that does not fit the number makes the answer Unknown.
function Get-VersionState([string]$Text, [string]$Channel) {
    $v = ConvertTo-HaloVersion $Text
    if (-not $v -or $v.Major -ne 2) { return 'Unknown' }
    if ($v -lt $FixedStable) { return 'Affected' }
    if ($v -ge $FixedBeta) { return 'Fixed' }
    if ($v -ge $BetaStart) { return 'Affected' }
    if ($Channel -match 'beta|candidate') { return 'Unknown' }   # Halo: every beta before 2.264.9 is affected
    'Fixed'
}
# One verdict from every version seen for an installation. Different answers are a conflict, never "fixed".
function Resolve-HaloVersion($Versions, [string]$Channel) {
    $list = @($Versions | Where-Object { $_ } | Sort-Object -Unique)
    $states = @($list | ForEach-Object { Get-VersionState $_ $Channel } | Sort-Object -Unique)
    $state = if (-not $list.Count) { 'Unknown' } elseif ($states.Count -eq 1) { $states[0] } else { 'Conflict' }
    [pscustomobject]@{ State = $state; Versions = $list; Channel = $(if ($Channel) { $Channel } else { 'Unknown' }) }
}

# ----------------------------------------------------------------- reporting (contract shared with NemesIIS Hunt)
$Findings = New-Object System.Collections.Generic.List[object]
$script:MaxFindings = 20000
$script:FindingsTruncated = $false
$script:ExcludedRules = @{}
$script:Coverage = [ordered]@{}
$CoverageStates = 'Successfully inspected', 'No relevant events', 'Not available', 'Not configured', 'Access denied', 'Read failed', 'Incomplete'

function ConvertTo-UtcText([datetime]$Time) { $Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", [Globalization.CultureInfo]::InvariantCulture) }
function Get-ShortHash([string]$Value) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Value))[0..3] | ForEach-Object { $_.ToString('x2') }) } finally { $sha.Dispose() }
}
# Every text that leaves the script goes through here: secrets and personal data out, control characters out (a log line
# can hold terminal escape codes), length limited.
function Protect-Evidence([string]$Text, [int]$Max = 1500) {
    if (-not $Text) { return '' }
    $o = [Text.RegularExpressions.RegexOptions]::IgnoreCase
    $t = [regex]::Replace($Text, '[\x00-\x1f\x7f-\x9f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]+', ' ')
    if ($t.Length -gt 4000) { $t = $t.Substring(0, 4000) }   # with the bounded patterns below: a hostile log line cannot stall the run
    $t = [regex]::Replace($t, '((?:proxy-)?authorization["'']?\s*[:=]\s*["'']?)[^"'';,|]+', '${1}[REDACTED]', $o)
    $t = [regex]::Replace($t, '\b(bearer|basic)\s+[\w.~+/=-]{8,}', '$1 [REDACTED]', $o)
    $t = [regex]::Replace($t, '(?<![A-Za-z0-9])([\w-]{0,40}?(?:password|passwd|passphrase|pwd|pass|token|api[_-]?key\w*|secret\w*|auth|session(?:id)?|cookie|thumbprint|connection_?string)["'']?\s*[:=]\s*)("[^"]*"?|''[^'']*''?|[^\s&;,"'']+)', '${1}[REDACTED]', $o)
    $t = [regex]::Replace($t, '(\s[-/](?:p|pw|pwd|pass|password|token|secret|apikey|key)[\s:]+)("[^"]*"?|''[^'']*''?|[^\s"'']+)', '${1}[REDACTED]', $o)
    $t = [regex]::Replace($t, '(\s[-/]e(?:nc|ncodedcommand|c)?\s+)["'']?[A-Za-z0-9+/=]{16,}["'']?', '${1}[ENCODED]', $o)
    $t = [regex]::Replace($t, '\beyJ[\w-]{8,}(?:\.[\w-]+){0,2}', '[REDACTED]')
    $t = [regex]::Replace($t, '\bnet1?(?:\.exe)?"?\s+(?:user|use)\s.*$', { param($m) ($m.Value -split '\s+')[0..1] -join ' ' }, $o) -replace '(?i)(\bnet1?(?:\.exe)?"? (?:user|use))$', '$1 [ARGUMENTS REMOVED]'
    $t = [regex]::Replace($t, '(?<![A-Za-z0-9+])(?![0-9a-fA-F]{64}(?![A-Za-z0-9+]))[A-Za-z0-9+]{40,}={0,2}', '[REDACTED]')
    $t = [regex]::Replace($t, '[\w.+%-]{1,64}@(?!halopsa-lab\.invalid)([\w-]{1,63}(?:\.[\w-]{1,63}){1,8})', '[MAIL]@$1')
    if ($t.Length -gt $Max) { $t = $t.Substring(0, $Max) + '...' }
    $t
}
# A URL for the report: the path, and only the names of the query parameters.
function Get-SafeUrl([string]$Path, [string]$Query) {
    $p = if ($Path.Length -gt 200) { $Path.Substring(0, 200) + '...' } else { $Path }
    if (-not $Query) { return $p }
    $names = @($Query -split '&' | Select-Object -First 10 | ForEach-Object { ($_ -split '=', 2)[0] } | ForEach-Object { if ($_.Length -gt 40) { $_.Substring(0, 40) } else { $_ } })
    "$p`?$(($names | ForEach-Object { "$_=.." }) -join '&')"
}
# Excel runs a cell that starts with = + - or @ (also after white space) as a formula.
function Get-SafeCsvText([string]$Text) { if ($Text -match '^\s*[=+\-@\uFF1D\uFF0B\uFF0D\uFF20]') { "'" + $Text } else { $Text } }
function Get-RecommendedAction([string]$EvidenceType) {
    switch ($EvidenceType) {
        'Exposure'            { 'Take the server offline, preserve logs and a database backup, then upgrade to 2.250.115 (stable) or 2.264.9 (beta) or later.' }
        'Scan'                { 'Note the address and time, and check what else it requested.' }
        'ExploitationAttempt' { 'Check the Halo database evidence and the host findings: the request does not show whether it worked.' }
        'PostExploitation'    { 'Isolate the server from the internet and the internal network, preserve evidence, and contact Halo Support before changing anything.' }
        'SuspiciousActivity'  { 'Check with the owner of the system whether this was expected.' }
        'CoverageGap'         { 'Supply the missing evidence and run again. This part was not checked.' }
        default               { 'For context.' }
    }
}
function Add-Finding {
    param(
        [Parameter(Mandatory)][string]$Check,
        [Parameter(Mandatory)][ValidateSet('High', 'Medium', 'Info')][string]$Severity,
        [string]$Detail,
        [Parameter(Mandatory)][ValidateSet('Exposure', 'Scan', 'ExploitationAttempt', 'PostExploitation', 'SuspiciousActivity', 'Context', 'CoverageGap')][string]$EvidenceType,
        [ValidateSet('Low', 'Moderate', 'High')][string]$Confidence = 'Moderate',
        [string]$RuleId,
        [hashtable]$Extra = @{}
    )
    if ($RuleId -and $script:ExcludedRules.ContainsKey($RuleId)) { $script:ExcludedRules[$RuleId][$Severity]++; return }
    if ($Findings.Count -ge $script:MaxFindings -and $Severity -ne 'High') { $script:FindingsTruncated = $true; return }
    $f = [pscustomobject][ordered]@{
        Severity = $Severity; Check = (Protect-Evidence $Check 200); Detail = (Protect-Evidence $Detail); Host = $env:COMPUTERNAME; Tool = $ToolName
        EvidenceType = $EvidenceType; Confidence = $Confidence; RuleId = $RuleId
        TimestampUTC = $(if ($Extra.Time) { ConvertTo-UtcText $Extra.Time } else { '' })
        SourceFile = (Protect-Evidence $Extra.SourceFile 400); SourceLineNumber = [string]$Extra.SourceLineNumber
        SourceIP = (Protect-Evidence $Extra.SourceIP 64); HttpMethod = (Protect-Evidence $Extra.HttpMethod 16); HttpStatus = (Protect-Evidence $Extra.HttpStatus 16)
        MatchedIndicators = (Protect-Evidence (@($Extra.MatchedIndicators | Where-Object { $_ }) -join ', ') 600); CorrelationId = [string]$Extra.CorrelationId
        RecommendedAction = $(if ($Extra.Action) { [string]$Extra.Action } else { Get-RecommendedAction $EvidenceType })
    }
    $Findings.Add($f)
    Write-Host ("  [{0}] {1}: {2}" -f $f.Severity, $f.Check, $f.Detail) -ForegroundColor @{ High = 'Red'; Medium = 'Yellow'; Info = 'Gray' }[$Severity]
}
function Write-Section([string]$Title) { Write-Host "`n=== $Title ===" -ForegroundColor Cyan }

# A source that a healthy server may not have (-Optional) is only a gap when it exists and could not be read.
function Test-CoverageGap([string]$State, [bool]$Optional) {
    if ($State -in 'Successfully inspected', 'No relevant events') { return $false }
    -not ($Optional -and $State -in 'Not available', 'Not configured')
}
function Set-Coverage([string]$Source, [string]$State, [string]$Detail = '', [switch]$Optional) {
    if ($CoverageStates -notcontains $State) { $State = 'Read failed' }
    $script:Coverage[$Source] = [pscustomobject]@{ Source = $Source; State = $State; Detail = (Protect-Evidence $Detail 700); Gap = (Test-CoverageGap $State ([bool]$Optional)) }
}
function Get-FindingCounts($Rows) {
    $c = [pscustomobject]@{ High = 0; Medium = 0; Exposure = 0 }
    foreach ($r in $Rows) {
        if ($r.Severity -eq 'Info') { continue }
        if ($r.EvidenceType -eq 'Exposure') { $c.Exposure++ } else { $c.($r.Severity)++ }
    }
    $c
}
# True when there are High or Medium findings and all of them are scans or attempts.
function Test-AttemptsOnly($Rows) {
    $f = @(foreach ($r in $Rows) { if ($r.Severity -ne 'Info' -and $r.EvidenceType -ne 'Exposure') { $r } })
    $f.Count -gt 0 -and -not @($f | Where-Object { $_.EvidenceType -notin 'Scan', 'ExploitationAttempt' }).Count
}
function Get-HuntExitCode($Counts, [bool]$HasGaps) { if ($Counts.High) { 2 } elseif ($Counts.Medium) { 1 } elseif ($Counts.Exposure) { 4 } elseif ($HasGaps) { 3 } else { 0 } }
function Get-ProcessExitCode([int]$Code, [bool]$Remediations) { if ($Remediations) { [int]($Code -ne 0) } else { $Code } }
function New-RunInfo([string]$Version, [string]$RunId, [datetime]$Start, [datetime]$End, [datetime]$Since, [string]$CatalogueAsOf) {
    [ordered]@{ ToolVersion = $Version; RunId = $RunId; RunStartUTC = (ConvertTo-UtcText $Start); RunEndUTC = (ConvertTo-UtcText $End)
        HuntSinceUTC = (ConvertTo-UtcText $Since); CatalogueAsOf = $CatalogueAsOf }
}
# The rows of every report format. $ForCsv adds the formula guard.
function Get-ReportRows($Rows, [bool]$ForCsv, $Run) {
    foreach ($r in $Rows) {
        $o = [ordered]@{}
        foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = [string]$p.Value }
        foreach ($k in $Run.Keys) { $o[$k] = [string]$Run[$k] }
        if ($ForCsv) { foreach ($k in @($o.Keys)) { $o[$k] = Get-SafeCsvText $o[$k] } }
        [pscustomobject]$o
    }
}
function Get-RunSummary($Counts, $Gaps, [bool]$Partial, $Excluded, $Run, [string]$Report, [int]$Attempts, [bool]$AttemptsOnly, [bool]$OutcomeUnknown, [string]$Mode) {
    $code = Get-HuntExitCode $Counts ($Partial -or @($Gaps).Count -gt 0)
    [ordered]@{
        verdict = @{ 0 = 'NoIndicators'; 1 = 'Medium'; 2 = 'High'; 3 = 'CoverageGap'; 4 = 'Exposure' }[$code]
        exitCode = $code; high = $Counts.High; medium = $Counts.Medium; exposure = $Counts.Exposure; gaps = @($Gaps).Count; partial = $Partial
        attempts = $Attempts; attemptsOnly = $AttemptsOnly; outcomeUnknown = $OutcomeUnknown; mode = $Mode; excludedRules = @($Excluded)
        host = $env:COMPUTERNAME; version = $Run.ToolVersion; latestVersion = $null; runId = $Run.RunId; report = $(if ($Report) { $Report } else { $null })
    }
}
# One line of JSON of at most $Max characters: the rule list is shortened first, then the start of the report path.
function ConvertTo-SummaryLine($Summary, [int]$Max = 1000) {
    $s = [ordered]@{}; foreach ($k in $Summary.Keys) { $s[$k] = $Summary[$k] }
    $rules = @($s.excludedRules); $keep = $rules.Count
    while (($line = ConvertTo-Json -InputObject $s -Compress -Depth 3).Length -gt $Max) {
        if ($keep -gt 0) { $keep--; $s.excludedRules = @(@($rules | Select-Object -First $keep) + "+$($rules.Count - $keep) more"); continue }
        if (-not $s.report) { break }
        $s.report = '...' + $s.report.Substring([Math]::Min($s.report.Length, $line.Length - $Max + 3))
        return ConvertTo-Json -InputObject $s -Compress -Depth 3
    }
    $line
}
function Write-Reports([string]$CsvPath, $Rows, $Run, $Summary, $GapNames, [bool]$WithJson, [bool]$WithJsonLines) {
    $noBom = New-Object Text.UTF8Encoding($false)
    [IO.File]::WriteAllLines($CsvPath, [string[]]@(Get-ReportRows $Rows $true $Run | ConvertTo-Csv | Where-Object { $_ -notlike '#TYPE *' }), (New-Object Text.UTF8Encoding($true)))   # BOM: Excel. 5.1 adds a #TYPE line, and the switch against it is obsolete in 7
    $plain = @(Get-ReportRows $Rows $false $Run)
    if ($WithJson) { [IO.File]::WriteAllText([IO.Path]::ChangeExtension($CsvPath, '.json'), (ConvertTo-Json -InputObject $plain -Depth 3), $noBom) }
    if ($WithJsonLines) {
        $lines = New-Object System.Collections.Generic.List[string]
        foreach ($r in $plain) { $o = [ordered]@{ RecordType = 'Finding' }; foreach ($p in $r.PSObject.Properties) { $o[$p.Name] = $p.Value }; $lines.Add((ConvertTo-Json -InputObject $o -Compress)) }
        $o = [ordered]@{ RecordType = 'Summary' }; foreach ($k in $Summary.Keys) { $o[$k] = $Summary[$k] }; $o['coverageGaps'] = @($GapNames)
        $lines.Add((ConvertTo-Json -InputObject $o -Compress -Depth 3))
        [IO.File]::WriteAllText([IO.Path]::ChangeExtension($CsvPath, '.jsonl'), (($lines -join "`n") + "`n"), $noBom)
    }
}
function Read-PrivateIocFile([string]$Path) {
    if ($Path -match '^(\\\\|//|[A-Za-z][A-Za-z0-9+.-]+://)') { throw 'PrivateIocFile must be a local path, not a network share or a URL.' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw 'PrivateIocFile was not found.' }
    if ((Get-Item -LiteralPath $Path).Length -gt 1MB) { throw 'PrivateIocFile is larger than 1 MB.' }
    try { $j = [IO.File]::ReadAllText((Resolve-Path -LiteralPath $Path).ProviderPath) | ConvertFrom-Json } catch { throw 'PrivateIocFile is not valid JSON.' }
    if (-not $j -or -not $j.PSObject.Properties['sha256']) { throw 'PrivateIocFile must be a JSON object with a "sha256" array.' }
    foreach ($h in @($j.sha256)) {
        if ($h -isnot [string] -or $h -notmatch '^[0-9a-fA-F]{64}\z') { throw 'PrivateIocFile has a sha256 entry that is not 64 hex characters.' }
        $h.ToLowerInvariant()
    }
}
# powershell.exe -File passes "a,b" as one string. Split it, unless a path with that name exists.
function Expand-PathList([string[]]$Paths) {
    foreach ($p in $Paths) { if ($p -like '*,*' -and -not (Test-Path -LiteralPath $p)) { $p -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ } } elseif ($p) { $p } }
}
# Problems with the parameter combination, as text. Nothing when it is fine.
function Get-ParameterProblem($P) {
    if ($P.OnlyIisLogs -and ($P.HaloEvidencePath -or $P.HaloRoot -or $P.HaloReportsPath)) { return '-OnlyIisLogs reads only web logs: leave out -HaloEvidencePath, -HaloRoot and -HaloReportsPath, or use -OfflineOnly.' }
    if ($P.OfflineOnly -and $P.OnlyIisLogs -and -not $P.LogPath) { return '-OfflineOnly with -OnlyIisLogs needs -LogPath.' }
    if ($P.OfflineOnly -and -not ($P.LogPath -or $P.HaloEvidencePath -or $P.HaloRoot -or $P.HaloReportsPath)) { return '-OfflineOnly needs evidence to read: -LogPath, -HaloEvidencePath, -HaloRoot or -HaloReportsPath.' }
    foreach ($n in 'LogPath', 'HaloRoot', 'HaloReportsPath', 'HaloEvidencePath') {
        foreach ($x in @($P[$n])) { if ($x -and -not (Test-Path -LiteralPath $x)) { return "-${n}: path not found: $x" } }
    }
    if ($P.HaloEvidencePath -and -not (Test-Path -LiteralPath $P.HaloEvidencePath -PathType Container)) { return '-HaloEvidencePath must be a folder.' }
    if ($P.Since -gt (Get-Date)) { return '-Since is in the future.' }
    # Reports in the evidence would change it, and a Halo folder can be readable from the internet
    if ($P.OutDir) {
        foreach ($n in 'LogPath', 'HaloRoot', 'HaloReportsPath', 'HaloEvidencePath') {
            foreach ($x in @($P[$n])) { if ($x -and ("$($P.OutDir.TrimEnd('\'))\").StartsWith("$((Resolve-Path -LiteralPath $x).ProviderPath.TrimEnd('\'))\", [StringComparison]::OrdinalIgnoreCase)) { return "-OutDir is inside -${n}: choose a folder outside the evidence." } }
        }
    }
}

# ----------------------------------------------------------------- run-time budget
$script:RunClock = [Diagnostics.Stopwatch]::StartNew()
$script:BudgetMs = 0
$script:BudgetSteps = New-Object System.Collections.Generic.List[string]
function Test-OverBudget([string]$Step) {
    if (-not $script:BudgetMs -or $script:RunClock.ElapsedMilliseconds -lt $script:BudgetMs) { return $false }
    if (-not $script:BudgetSteps.Contains($Step)) { $script:BudgetSteps.Add($Step) }
    $true
}

# ----------------------------------------------------------------- files
$script:MaxScanDepth = 12
$script:MaxFilesPerRoot = 200000
# Files under $Root that match $NameRx, without following reparse points, bounded by depth and by the number of files looked at.
function Get-BoundedFiles([string]$Root, [string]$NameRx = '.', [string]$Step = 'File walk') {
    $files = New-Object System.Collections.Generic.List[object]; $notes = New-Object System.Collections.Generic.List[string]
    $sent = New-Object System.Collections.Generic.List[string]; $seen = 0
    if (Test-Path -LiteralPath $Root -PathType Leaf) { $f = Get-Item -LiteralPath $Root -Force; if ($f.Name -match $NameRx) { $files.Add($f) } }
    elseif (Test-Path -LiteralPath $Root) {
        $stack = New-Object System.Collections.Generic.Stack[object]
        $stack.Push(@((Get-Item -LiteralPath $Root -Force), 0))
        :walk while ($stack.Count) {
            if (Test-OverBudget $Step) { $notes.Add('stopped: the -MaxMinutes budget ran out'); break }
            $dir, $depth = $stack.Pop()
            if ($dir.FullName -match '\\Attachments\\SentItems$') { $sent.Add($dir.FullName) }
            try {
                foreach ($c in $dir.EnumerateFileSystemInfos()) {
                    if ($c -is [IO.DirectoryInfo]) {
                        if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { $notes.Add("reparse point not followed: $($c.FullName)") }
                        elseif ($depth -ge $script:MaxScanDepth) { $notes.Add("depth limit: $($c.FullName)") }
                        else { $stack.Push(@($c, ($depth + 1))) }
                    } else {
                        if (++$seen -gt $script:MaxFilesPerRoot) { $notes.Add("limit of $($script:MaxFilesPerRoot) files reached under $Root"); break walk }
                        if ($c.Name -match $NameRx) { $files.Add($c) }
                    }
                }
            } catch { $notes.Add("could not list $($dir.FullName): $($_.Exception.GetBaseException().GetType().Name)") }
        }
    } else { $notes.Add("not found: $Root") }
    [pscustomobject]@{ Files = $files; Notes = $notes; SentItems = $sent; Seen = $seen }
}
$SentRiskyRx = '\.(rxt|exe|dll|ps1|psm1|bat|cmd|com|scr|vbs|vbe|js|jse|wsf|hta|config|aspx|ashx|asmx|asp|php|msi)$'
# Rating of a file in a SentItems folder by name, or nothing for an ordinary attachment.
function Get-SentFileRating([string]$Name, [bool]$HasMarker) {
    if ($Name -match $ToolFileRx) { return [pscustomobject]@{ Rule = 'HALO-FILE-001'; Severity = 'High'; Confidence = 'High'; Text = 'name used by the public tool' } }
    if ($Name -eq 'web.config') {
        if ($HasMarker) { return [pscustomobject]@{ Rule = 'HALO-FILE-002'; Severity = 'High'; Confidence = 'High'; Text = "holds the tool's header $ConfigMarker" } }
        return [pscustomobject]@{ Rule = 'HALO-FILE-002'; Severity = 'Medium'; Confidence = 'Moderate'; Text = 'a web.config does not belong in this folder; the header of the tool is not in it' }
    }
    if ($Name -match $SentRiskyRx) { [pscustomobject]@{ Rule = 'HALO-FILE-003'; Severity = 'Medium'; Confidence = 'Low'; Text = 'unexpected file type for a sent attachment' } }
}
# True, False, or $null when the file could not be read. Only this one marker is looked for; the content is not reported.
function Test-FileMarker([string]$Path, [string]$Marker) {
    $s = $null
    try {
        $s = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        $b = New-Object byte[] 262144; $n = $s.Read($b, 0, $b.Length)
        ([Text.Encoding]::UTF8.GetString($b, 0, $n) + [Text.Encoding]::Unicode.GetString($b, 0, $n)).IndexOf($Marker, [StringComparison]::OrdinalIgnoreCase) -ge 0
    } catch { $null } finally { if ($s) { $s.Dispose() } }
}
function Get-Sha256([string]$Path) {
    $s = $null; $h = $null
    try {
        $s = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')
        if ($s.Length -gt 200MB) { return '' }
        $h = [Security.Cryptography.SHA256]::Create()
        -join ($h.ComputeHash($s) | ForEach-Object { $_.ToString('x2') })
    } catch { '' } finally { if ($s) { $s.Dispose() }; if ($h) { $h.Dispose() } }
}

# ----------------------------------------------------------------- Halo and IIS discovery
# Sites from applicationHost.config text: applications with folder and pool, and the log settings.
function Get-IisSites([string]$Xml) {
    $doc = New-Object System.Xml.XmlDocument; $doc.XmlResolver = $null; $doc.LoadXml($Xml)
    $ex = { param($s) [Environment]::ExpandEnvironmentVariables([string]$s) }
    $def = $doc.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
    $appDef = $doc.SelectSingleNode('/configuration/system.applicationHost/sites/applicationDefaults')
    $defPool = if ($appDef -and $appDef.GetAttribute('applicationPool')) { $appDef.GetAttribute('applicationPool') } else { 'DefaultAppPool' }
    foreach ($s in $doc.SelectNodes('/configuration/system.applicationHost/sites/site')) {
        $lf = $s.SelectSingleNode('logFile')
        $attr = { param($n, $d) if ($lf -and $lf.GetAttribute($n)) { $lf.GetAttribute($n) } elseif ($def -and $def.GetAttribute($n)) { $def.GetAttribute($n) } else { $d } }
        $apps = foreach ($a in $s.SelectNodes('application')) {
            $v = $a.SelectSingleNode("virtualDirectory[@path='/']")
            if ($v) { [pscustomobject]@{ Path = $a.GetAttribute('path'); Folder = (& $ex $v.GetAttribute('physicalPath')); Pool = $(if ($a.GetAttribute('applicationPool')) { $a.GetAttribute('applicationPool') } else { $defPool }) } }
        }
        [pscustomobject]@{ Name = $s.GetAttribute('name'); Id = $s.GetAttribute('id'); Apps = @($apps)
            LogDir = (& $ex (& $attr 'directory' '%SystemDrive%\inetpub\logs\LogFiles')); LogOn = ((& $attr 'enabled' 'true') -ne 'false'); LogFormat = (& $attr 'logFormat' 'W3C') }
    }
}
# The documented layout: a web folder with \api\appsettings.json and \auth (or the upgrader). The settings file holds the
# connection string: only its presence is checked, it is never opened.
function Test-HaloWebRoot([string]$Path) {
    if (-not $Path) { return $false }
    (Test-Path -LiteralPath (Join-Path $Path 'api\appsettings.json')) -and ((Test-Path -LiteralPath (Join-Path $Path 'auth')) -or (Test-Path -LiteralPath (Join-Path $Path 'upgrader.exe')))
}
$HaloProductRx = 'halo\s*(psa|itsm|crm|service)|net\s*help\s*desk|^nhd'
# Installations: folder, pools, and why it was taken for Halo. Sites with api and auth in separate folders are matched too.
function Find-HaloInstalls($Sites, [string[]]$Roots) {
    $found = [ordered]@{}
    $add = { param($folder, $pools, $why)
        if (-not $folder) { return }
        $k = $folder.TrimEnd('\').ToLowerInvariant()
        if (-not $found.Contains($k)) { $found[$k] = [pscustomobject]@{ Folder = $folder.TrimEnd('\'); Pools = @(); Why = $why } }
        $found[$k].Pools = @(@($found[$k].Pools) + @($pools) | Where-Object { $_ } | Sort-Object -Unique) }
    foreach ($s in $Sites) {
        $pools = @($s.Apps | ForEach-Object { $_.Pool } | Sort-Object -Unique)
        $root = @($s.Apps | Where-Object { $_.Path -eq '/' })[0]
        if ($root -and (Test-HaloWebRoot $root.Folder)) { & $add $root.Folder $pools "IIS site '$($s.Name)'"; continue }
        foreach ($a in $s.Apps) {
            if (Test-HaloWebRoot $a.Folder) { & $add $a.Folder @($a.Pool) "IIS application '$($s.Name)$($a.Path)'" }
            elseif ((Test-Path -LiteralPath (Join-Path $a.Folder 'appsettings.json')) -and @(Get-HaloFileVersions $a.Folder).Count) { & $add $a.Folder @($a.Pool) "IIS application '$($s.Name)$($a.Path)' (Halo files)" }
        }
    }
    foreach ($r in $Roots) { & $add $r @() '-HaloRoot' }
    if (Test-HaloWebRoot 'C:\Halo\WebApp') { & $add 'C:\Halo\WebApp' @() 'documented default folder' }
    @($found.Values)
}
# Version numbers in the metadata of Halo's own program files, in the folder and in \api.
function Get-HaloFileVersions([string]$Folder) {
    foreach ($d in $Folder, (Join-Path $Folder 'api')) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.dll', '.exe' } | Select-Object -First 2000)) {
            $i = $f.VersionInfo
            if ("$($i.CompanyName)|$($i.ProductName)" -notmatch $HaloProductRx -and $f.Name -notmatch '^(halo|nethelpdesk|nhd)') { continue }
            foreach ($t in $i.ProductVersion, $i.FileVersion) {
                $v = ConvertTo-HaloVersion (([string]$t -split '[+\s-]')[0])
                if ($v -and $v.Major -eq 2 -and $v.Minor -ge 10) { [pscustomobject]@{ Version = $v.ToString(3); File = $f.FullName; Written = $f.LastWriteTimeUtc }; break }
            }
        }
    }
}

# ----------------------------------------------------------------- web logs
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
$script:MaxLineChars = 65536
$script:MaxArchiveChars = 4GB        # decompressed characters per compressed file or archive
$script:MaxArchiveEntries = 5000
$script:MaxRecords = 200000
$script:LogIssues = New-Object System.Collections.Generic.List[string]
$script:LogStats = New-Object System.Collections.Generic.List[object]
$script:LogDuplicates = 0
$PrivateIpRx = '^(10\.|127\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.|169\.254\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|::1$|f[cd][0-9a-f]{2}:|fe80:)'
# Only lines that can matter go to the slow part. Reading tickets is most of the traffic of Halo, so the API paths count only
# with a method that writes. The percent codes are the ones that can hide a letter, a slash or another percent sign.
$WriteMethodRx = [regex]::new('(?:^|\s)(?:POST|DELETE)\s', 'IgnoreCase, CultureInvariant, Compiled')
$ApiPathRx = [regex]::new('api[\\/]+(tickets|emailstore|emailtemplate|kbarticle|fieldinfo|control|workflow|agent)', 'IgnoreCase, CultureInvariant, Compiled')
$LogPrefilter = [regex]::new('sentitems|setuptabgroup|%(2[5f]|5[0-9acf]|[46][1-9a-f]|7[0-9a])|' + (@($ToolUaRx, $BodyFieldRx, (Join-Regex $ListedIps.Keys) | Where-Object { $_ }) -join '|'), 'IgnoreCase, CultureInvariant, Compiled')

# Decode up to three times: an encoded path must not hide a request.
function Expand-Url([string]$Text) {
    if ($Text.Length -gt 8192) { $Text = $Text.Substring(0, 8192) }
    for ($i = 0; $i -lt 3 -and $Text.Contains('%'); $i++) { try { $n = [uri]::UnescapeDataString($Text) } catch { break }; if ($n -ceq $Text) { break }; $Text = $n }
    $Text
}
# What a request is in the published chain. '' when it plays no part.
function Get-RequestKind([string]$Method, [string]$Path, [string]$Query) {
    $p = ($Path.ToLowerInvariant() -replace '[\\/]+', '/').TrimEnd('/', ' ')
    if ("$p/".Contains('/attachments/sentitems/')) { return 'SentItems' }
    if ($p -notmatch '(?:^|/)api/(.+)$') { return '' }
    $r = $Matches[1]
    if ($r -eq 'instanceinfo') { return 'InstanceInfo' }
    if ($r -eq 'setuptabgroup' -and $Method -eq 'GET') { return 'Admin' }
    if ($Method -eq 'POST') {
        switch ($r) { 'tickets' { return 'Ticket' } 'kbarticle/vote' { return 'Vote' } 'emailstore' { return 'Store' } 'emailtemplate/preview' { return 'Preview' } }
        if (($r -eq 'fieldinfo' -and $Query -match 'bulkresponse=true') -or $r -in 'control', 'workflow', 'emailtemplate', 'agent') { return 'Support' }
    }
    if ($Method -eq 'DELETE' -and $r -match '^(tickets|emailstore|emailtemplate|workflow)(/|$)') { return 'Support' }
    ''
}
# Browser, Script, or Unknown when the log does not record the User-Agent.
function Get-ClientKind([string]$UserAgent, [bool]$Logged) {
    if (-not $Logged) { return 'Unknown' }
    if ($UserAgent -match '^Mozilla/\d' -and ($ToolUaRx -eq '' -or $UserAgent -notmatch $ToolUaRx)) { 'Browser' } else { 'Script' }
}
# Behind a proxy c-ip is the proxy. The right-most public address of X-Forwarded-For was added by the nearest proxy; the
# ones to its left are whatever the client sent. A public c-ip is kept, because anyone can send the header.
function Get-ForwardedClient([string]$ClientIp, [string]$Forwarded) {
    if (-not $Forwarded -or $ClientIp -notmatch $PrivateIpRx) { return '' }
    $ips = @(foreach ($p in ($Forwarded.Replace('+', ' ') -split ',')) {
            $p = $p.Trim(); if ($p -match '^\[([0-9a-fA-F:.]+)\](:\d+)?$' -or $p -match '^(\d{1,3}(?:\.\d{1,3}){3}):\d+$') { $p = $Matches[1] }
            $a = $null; if (($p -match '^\d{1,3}(\.\d{1,3}){3}$' -or $p.Contains(':')) -and [Net.IPAddress]::TryParse($p, [ref]$a)) { $p }
        })
    $pub = @($ips | Where-Object { $_ -notmatch $PrivateIpRx })
    if ($pub.Count) { $pub[-1] } else { '' }
}
function New-LogRecord($Time, [string]$Ip, [string]$Forwarded, [string]$Method, [string]$Path, [string]$Query, [string]$Status, [string]$Ua, [bool]$UaLogged, [string]$File, [int]$Line) {
    $dp = Expand-Url $Path; $dq = Expand-Url $Query
    $kind = Get-RequestKind $Method.ToUpperInvariant() $dp $dq
    $ua2 = $Ua.Replace('+', ' ')
    $tool = $ToolUaRx -and $ua2 -match $ToolUaRx
    $field = @(if ($BodyFieldRx) { [regex]::Matches("$dp $dq", $BodyFieldRx, 'IgnoreCase') | ForEach-Object { $_.Value.ToLowerInvariant() } | Sort-Object -Unique })
    $fwd = Get-ForwardedClient $Ip $Forwarded
    $client = if ($fwd) { $fwd } else { $Ip }
    $listed = $ListedIps.ContainsKey($client)
    $cl = Get-ClientKind $ua2 $UaLogged
    # A preview that worked can end with 500: the renderer may crash after it ran the code of the attacker
    $okRx = if ($kind -eq 'Preview') { '^(2\d\d|500)$' } else { '^2\d\d$' }
    if (-not ($tool -or $listed -or $field.Count)) {
        if ($kind -in '', 'InstanceInfo') { return }
        if ($kind -ne 'SentItems' -and $cl -eq 'Browser' -and $kind -notin 'Ticket', 'Store', 'Preview') { return }
    }
    [pscustomobject]@{ Time = $Time; Ip = $client; Proxy = $(if ($fwd) { $Ip } else { '' }); Attributed = ($client -notmatch $PrivateIpRx); Method = $Method.ToUpperInvariant(); Path = $dp; Query = $dq
        Kind = $kind; Status = $Status; Accepted = ($Status -match $okRx); Client = $cl; Ua = $ua2; Tool = [bool]$tool; Listed = $listed; Fields = $field; File = $File; Line = $Line }
}
# One W3C or HTTPERR file, streamed. Emits records for the requests that matter; statistics and problems go to script lists.
function Read-W3CLog($Reader, [string]$Name, [datetime]$SinceUtc, $Seen, $CharBudget) {
    $sinceText = $SinceUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $limitText = [datetime]::UtcNow.AddMinutes(10).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    $st = [pscustomobject]@{ File = $Name; Lines = 0; InWindow = 0; First = ''; Last = ''; Oldest = '' }; $script:LogStats.Add($st)
    $leaf = (($Name -split '[\\/|]')[-1]) -replace '\.gz$', ''
    $f = $null; $buf = New-Object char[] 65536; $carry = ''; $ln = 0; $skip = $false
    $bad = 0; $long = 0; $unmapped = 0; $future = 0; $noTime = $false; $eof = $false; $emitted = 0; $simple = $false; $di = -1; $ti = -1; $missing = ''
    while (-not $eof) {
        if (Test-OverBudget 'Web logs') { $script:LogIssues.Add("${Name}: stopped at line ${ln}, the -MaxMinutes budget ran out"); break }
        $n = $Reader.Read($buf, 0, $buf.Length)
        if ($n -le 0) { $eof = $true; $parts = @($carry, ''); $carry = ''; if ($skip) { break } }
        else {
            if ($null -ne $CharBudget) { $CharBudget.Left -= $n; if ($CharBudget.Left -lt 0) { $script:LogIssues.Add("${Name}: stopped, the archive expands beyond the size limit"); break } }
            $parts = ($carry + [string]::new($buf, 0, $n)).Split([char]10); $carry = $parts[-1]
            if ($skip) { if ($parts.Count -eq 1) { $carry = ''; continue }; $parts[0] = ''; $skip = $false }
            if ($carry.Length -gt $script:MaxLineChars) { $long++; $carry = ''; $skip = $true }
        }
        for ($k = 0; $k -lt $parts.Count - 1; $k++) {
            $line = $parts[$k].TrimEnd("`r"); if (-not ($eof -and $line -eq '')) { $ln++ }
            if ($line.Length -eq 0) { continue }
            if ($line[0] -eq '#') {
                if ($line.StartsWith('#Fields:')) {
                    $names = $line.Substring(8).Trim() -split '\s+'; $f = @{}; for ($i = 0; $i -lt $names.Count; $i++) { $f[$names[$i].ToLowerInvariant()] = $i }
                    $di = if ($f.ContainsKey('date')) { $f['date'] } else { -1 }; $ti = if ($f.ContainsKey('time')) { $f['time'] } else { -1 }
                    $cols = @(foreach ($c in 'c-ip', 'cs-method', 'cs-uri-stem', 'cs-uri-query', 'sc-status', 'cs(user-agent)', 'x-forwarded-for', 'cs(x-forwarded-for)', 'cs-uri') { if ($f.ContainsKey($c)) { $f[$c] } else { -1 } }); $uaLogged = $cols[5] -ge 0
                    $simple = $di -eq 0 -and $ti -eq 1; if ($di -lt 0 -or $ti -lt 0) { $noTime = $true }
                    $m = @(foreach ($need in 'c-ip', 'cs-method', 'sc-status') { if (-not $f.ContainsKey($need)) { $need } }) + @(if (-not $f.ContainsKey('cs-uri-stem') -and -not $f.ContainsKey('cs-uri')) { 'cs-uri-stem' })
                    if ($leaf -notlike 'httperr*' -and -not $f.ContainsKey('cs(user-agent)')) { $m += 'cs(User-Agent)' }
                    if ($m.Count) { $missing = $m -join ', ' }
                }
                continue
            }
            $st.Lines++
            if ($null -eq $f) { $unmapped++; continue }
            $tok = $null
            if ($simple) { if ($line.Length -lt 19 -or $line[4] -ne '-' -or $line[13] -ne ':') { $bad++; continue }; $ts = $line.Substring(0, 19) }
            elseif ($di -ge 0 -and $ti -ge 0) { $tok = $line.Split(' '); if ($tok.Count -le [Math]::Max($di, $ti)) { $bad++; continue }; $ts = $tok[$di] + ' ' + $tok[$ti] }
            else { $ts = '' }
            if ($ts) {
                if (-not $st.Oldest -or [string]::CompareOrdinal($ts, $st.Oldest) -lt 0) { $st.Oldest = $ts }
                if ([string]::CompareOrdinal($ts, $sinceText) -lt 0) { continue }
                if ([string]::CompareOrdinal($ts, $limitText) -gt 0) { $future++ }
                if (-not $st.First -or [string]::CompareOrdinal($ts, $st.First) -lt 0) { $st.First = $ts }
                if ([string]::CompareOrdinal($ts, $st.Last) -gt 0) { $st.Last = $ts }
            }
            $st.InWindow++
            if (-not $LogPrefilter.IsMatch($line) -and -not ($WriteMethodRx.IsMatch($line) -and $ApiPathRx.IsMatch($line))) { continue }
            if (-not $tok) { $tok = $line.Split(' ') }
            if ($tok.Count -lt $f.Count) { if (-not $eof) { $bad++ }; continue }
            $ip, $method, $stem, $query, $status, $ua, $xff, $xff2, $uri = foreach ($c in $cols) { if ($c -lt 0 -or $tok[$c] -eq '-') { '' } else { $tok[$c] } }
            if ($cols[2] -lt 0) { $stem, $query = $uri -split '\?', 2 }
            $time = $null
            if ($ts) { $d = [datetime]::MinValue; if ([datetime]::TryParseExact($ts, 'yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal, AdjustToUniversal', [ref]$d)) { $time = $d } else { $bad++ } }
            if (-not $xff) { $xff = $xff2 }
            $rec = New-LogRecord $time $ip $xff $method ([string]$stem) ([string]$query) $status $ua $uaLogged $Name $ln
            if ($rec) { if ($Seen.Add("$leaf|$ln|$line")) { $rec; $emitted++ } else { $script:LogDuplicates++ } }
        }
        if ($emitted -gt $script:MaxRecords) { $script:LogIssues.Add("${Name}: stopped at line ${ln}, limit of $($script:MaxRecords) relevant requests"); break }
    }
    if ($bad) { $script:LogIssues.Add("${Name}: $bad damaged line(s) not read") }
    if ($long) { $script:LogIssues.Add("${Name}: $long line(s) over the length limit not read") }
    if ($unmapped) { $script:LogIssues.Add("${Name}: $unmapped line(s) before a #Fields: line not read (is this a W3C log?)") }
    if ($missing) { $script:LogIssues.Add("${Name}: the log does not record $missing") }
    if ($noTime) { $script:LogIssues.Add("${Name}: the log does not record date and time, so its requests cannot be placed in the window") }
    if ($future) { $script:LogIssues.Add("${Name}: $future record(s) from the future, check the clock of the server") }
}
# A proxy or WAF export in CSV with the columns timestamp, client_ip, method, path, status (and query, user_agent).
function Read-ProxyCsv([string]$Path, [datetime]$SinceUtc, $Seen) {
    $leaf = Split-Path $Path -Leaf
    if ((Get-Item -LiteralPath $Path).Length -gt 500MB) { $script:LogIssues.Add("${leaf}: larger than 500 MB, not read"); return }
    $head = Get-CsvHeader $Path
    $miss = @('timestamp', 'client_ip', 'method', 'path', 'status' | Where-Object { $_ -notin $head.Names })
    if ($miss.Count) { $script:LogIssues.Add("${leaf}: not a proxy export, missing column(s) $($miss -join ', ')"); return }
    $st = [pscustomobject]@{ File = $Path; Lines = 0; InWindow = 0; First = ''; Last = ''; Oldest = '' }; $script:LogStats.Add($st)
    $n = 1; $bad = 0; $hasUa = 'user_agent' -in $head.Names
    Import-Csv -LiteralPath $Path -Delimiter $head.Delimiter -Encoding UTF8 | ForEach-Object {
        $n++; $st.Lines++; $t = [DateTimeOffset]::MinValue
        # the offset must be in the value: a proxy export without one could be local time
        if ([string]$_.timestamp -notmatch '(Z|[+-]\d\d:?\d\d)$' -or -not [DateTimeOffset]::TryParse([string]$_.timestamp, [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$t)) { $bad++; return }
        $u = $t.UtcDateTime; $ts = $u.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
        if (-not $st.Oldest -or [string]::CompareOrdinal($ts, $st.Oldest) -lt 0) { $st.Oldest = $ts }
        if ($u -lt $SinceUtc) { return }
        $st.InWindow++; if (-not $st.First -or [string]::CompareOrdinal($ts, $st.First) -lt 0) { $st.First = $ts }; if ([string]::CompareOrdinal($ts, $st.Last) -gt 0) { $st.Last = $ts }
        $rec = New-LogRecord $u ([string]$_.client_ip) '' ([string]$_.method) (([string]$_.path -split '\?', 2)[0]) $(if ($_.query) { [string]$_.query } else { ([string]$_.path -split '\?', 2)[1] }) ([string]$_.status) ([string]$_.user_agent) $hasUa $Path $n
        if ($rec -and $Seen.Add("$leaf|$n|$ts|$($_.client_ip)|$($_.path)")) { $rec }
    }
    if ($bad) { $script:LogIssues.Add("${leaf}: $bad row(s) without a timestamp with a time zone, not read") }
}
# Every file: plain, .gz, the .log entries of a .zip (read in memory, never unpacked to disk), or a proxy .csv.
function Read-WebLogs($Files, [datetime]$Since) {
    $sinceUtc = $Since.ToUniversalTime(); $seen = New-Object 'System.Collections.Generic.HashSet[string]'; $kept = 0; $i = 0
    foreach ($file in $Files) {
        if (Test-OverBudget 'Web logs') { $script:LogIssues.Add("$(@($Files).Count - $i) file(s) not read, the -MaxMinutes budget ran out"); break }
        $i++; $stream = $null; $zip = $null
        try {
            $open = { param($s) New-Object IO.StreamReader($s, [Text.Encoding]::UTF8) }
            $emit = if ($file.Extension -eq '.csv') { Read-ProxyCsv $file.FullName $sinceUtc $seen }
            else {
                $stream = [IO.File]::Open($file.FullName, 'Open', 'Read', 'ReadWrite, Delete')   # IIS keeps today's log open
                if ($file.Extension -eq '.zip') {
                    $budget = [pscustomobject]@{ Left = $script:MaxArchiveChars }; $count = 0; $other = 0
                    $zip = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Read)
                    foreach ($e in $zip.Entries) {
                        if ($e.Name -eq '') { continue }
                        if (++$count -gt $script:MaxArchiveEntries) { $script:LogIssues.Add("$($file.Name): more than $($script:MaxArchiveEntries) entries, the rest was not read"); break }
                        if ($e.Name -notlike '*.log') { $other++; continue }
                        if ($budget.Left -lt 0) { break }
                        $es = $e.Open(); try { Read-W3CLog (& $open $es) "$($file.FullName)|$($e.FullName)" $sinceUtc $seen $budget } finally { $es.Dispose() }
                    }
                    if ($other) { $script:LogIssues.Add("$($file.Name): $other entr$(if ($other -eq 1) { 'y' } else { 'ies' }) other than .log not read") }
                } elseif ($file.Extension -eq '.gz') {
                    $gz = New-Object IO.Compression.GZipStream($stream, [IO.Compression.CompressionMode]::Decompress)
                    Read-W3CLog (& $open $gz) $file.FullName $sinceUtc $seen ([pscustomobject]@{ Left = $script:MaxArchiveChars })
                } else { Read-W3CLog (& $open $stream) $file.FullName $sinceUtc $seen $null }
            }
            foreach ($r in $emit) { if ($kept -ge $script:MaxRecords) { $script:LogIssues.Add("limit of $($script:MaxRecords) relevant requests reached, the rest was not analysed"); return }; $kept++; $r }
        } catch { $script:LogIssues.Add("$($file.Name): could not be read ($($_.Exception.GetBaseException().GetType().Name))") }
        finally { if ($zip) { $zip.Dispose() }; if ($stream) { $stream.Dispose() } }
    }
}
# The published chain for one client, or nothing. Records must be sorted by time. Halo: several ticket posts, two or more
# stored emails, then the preview, in this order. A vote replaces the ticket posts (second entry point).
function Get-ExploitChain($Records, [int]$Minutes) {
    $best = $null; $slack = [timespan]::FromSeconds(5)   # log times are in whole seconds, and two sources can differ a little
    $r = @($Records | Where-Object { $_.Kind -in 'Ticket', 'Vote', 'Store', 'Preview' }); $lo = 0; $hi = 0
    for ($i = 0; $i -lt $r.Count; $i++) {
        $p = $r[$i]; if ($p.Kind -ne 'Preview') { continue }
        if ($i % 50 -eq 0 -and (Test-OverBudget 'Web logs')) { break }
        # both ends of the window only move forward: the records are sorted
        while ($r[$lo].Time -lt $p.Time.AddMinutes(-$Minutes)) { $lo++ }
        while ($hi + 1 -lt $r.Count -and $r[$hi + 1].Time -le $p.Time + $slack) { $hi++ }
        if ($best -and -not $p.Accepted) { continue }   # cannot change the answer
        $w = $r[$lo..$hi]; $stores = 0; $storesOk = 0; $last = $null
        foreach ($x in $w) { if ($x.Kind -eq 'Store') { $stores++; $last = $x.Time; if ($x.Accepted) { $storesOk++ } } }
        if ($stores -lt 2) { continue }
        $n = @{ Ticket = 0; Vote = 0 }; $good = @{ Ticket = 0; Vote = 0 }; $browser = $false; $known = $true; $first = $null
        foreach ($x in $w) {
            if ($x.Kind -eq 'Preview') { if ($x -ne $p) { continue } }
            elseif ($x.Kind -ne 'Store') { if ($x.Time -gt $last + $slack) { continue }; $n[$x.Kind]++; if ($x.Accepted) { $good[$x.Kind]++ } }
            if (-not $first) { $first = $x }; if ($x.Client -eq 'Browser') { $browser = $true } elseif ($x.Client -eq 'Unknown') { $known = $false }
        }
        if ($n.Vote -lt 1 -and $n.Ticket -lt 2) { continue }
        $ok = $p.Accepted -and $storesOk -ge 2 -and ($good.Vote -ge 1 -or $good.Ticket -ge 2)
        $c = [pscustomobject]@{ Preview = $p; First = $first; Entries = $n.Ticket + $n.Vote; Stores = $stores; Accepted = $ok; Browser = $browser; Severity = $(if ($ok -and -not $browser -and $known) { 'High' } else { 'Medium' }) }
        if ($c.Severity -eq 'High') { return $c }
        if (-not $best -or ($c.Accepted -and -not $best.Accepted)) { $best = $c }
    }
    $best
}
# Findings for all requests: one per rule and client, with the number of requests, the span and the first line.
function Get-WebFindings($Records, [int]$Minutes) {
    # Without a usable client address (a proxy in front, nothing forwarded) requests are grouped by address and User-Agent.
    $groups = @{}   # Group-Object of 5.1 is slow with thousands of addresses
    foreach ($r in $Records) { $key = if ($r.Attributed) { $r.Ip } else { "$($r.Ip)|$($r.Ua)" }; if (-not $groups.ContainsKey($key)) { $groups[$key] = New-Object System.Collections.Generic.List[object] }; $groups[$key].Add($r) }
    foreach ($key in @($groups.Keys | Sort-Object)) {
        if (Test-OverBudget 'Web logs') { $script:LogIssues.Add('the requests of some addresses were not analysed, the -MaxMinutes budget ran out'); break }
        $all = @($groups[$key] | Sort-Object @{ Expression = { if ($_.Time) { $_.Time } else { [datetime]::MaxValue } } }, File, Line)
        $ip = $all[0].Ip; $proxied = -not $all[0].Attributed; $id = 'CORR-' + (Get-ShortHash $key)
        $new = { param($rule, $check, $sev, $type, $conf, $recs, $text, $ind)
            $recs = @($recs); $a = $recs[0]; $t = @($recs | Where-Object Time)
            $span = if ($t.Count) { "$(ConvertTo-UtcText $t[0].Time) to $(ConvertTo-UtcText $t[-1].Time)" } else { 'no times logged' }
            $codes = ($recs | Group-Object Status | Sort-Object Name | ForEach-Object { "$(if ($_.Name) { $_.Name } else { 'none' })=$($_.Count)" }) -join ' '
            $note = if ($proxied) { ' The address is private: probably a proxy, look the client up in its log.' } elseif ($a.Proxy) { " Address from X-Forwarded-For, through $($a.Proxy)." } else { '' }
            [pscustomobject]@{ Rule = $rule; Check = $check; Severity = $sev; Type = $type; Confidence = $conf; Count = $recs.Count; Records = $recs
                Detail = "$ip`: $($recs.Count) request(s), $span, HTTP $codes. First: $($a.Method) $(Get-SafeUrl $a.Path $a.Query). $text$note"
                Extra = @{ Time = $a.Time; SourceFile = ($a.File -split '[\\/]')[-1]; SourceLineNumber = $a.Line; SourceIP = $ip; HttpMethod = $a.Method; HttpStatus = $a.Status; MatchedIndicators = $ind; CorrelationId = $id } } }

        # One pass: a filter per rule is too slow with thousands of addresses
        $l = @{}; foreach ($k in 'tool', 'listed', 'sent', 'f8', 'prev', 'vote', 'timed', 'tick', 'store', 'okPrev', 'adm') { $l[$k] = New-Object System.Collections.Generic.List[object] }
        $entryAt = $null
        foreach ($x in $all) {
            if ($x.Kind -in 'Ticket', 'Vote' -and $x.Time) { $entryAt = $x.Time }
            $auto = $x.Client -ne 'Browser'
            if ($x.Tool) { $l.tool.Add($x) }; if ($x.Listed) { $l.listed.Add($x) }; if ($x.Fields.Count) { $l.f8.Add($x) }; if ($x.Time) { $l.timed.Add($x) }
            switch ($x.Kind) {
                'SentItems' { $l.sent.Add($x) }
                'Preview' { if ($auto) { $l.prev.Add($x) }; if ($x.Time -and $x.Accepted) { $l.okPrev.Add($x) } }
                'Vote' { if ($auto) { $l.vote.Add($x) } }
                'Ticket' { if ($x.Time) { $l.tick.Add($x) } }
                'Store' { if ($x.Time -and $auto) { $l.store.Add($x) } }
                'Admin' { if ($x.Time -and $x.Client -eq 'Script' -and $entryAt -and ($x.Time - $entryAt).TotalMinutes -le $Minutes) { $l.adm.Add($x) } }
            }
        }
        $tool = $l.tool.ToArray(); $listed = $l.listed.ToArray(); $sent = $l.sent.ToArray(); $f8 = $l.f8.ToArray(); $prev = $l.prev.ToArray(); $vote = $l.vote.ToArray(); $timed = $l.timed.ToArray(); $tick = $l.tick.ToArray(); $store = $l.store.ToArray()
        if ($tool.Count) {
            $scan = -not @($tool | Where-Object { $_.Kind -notin '', 'InstanceInfo' }).Count
            & $new 'HALO-WEB-002' 'Halo2Shell tool User-Agent' 'Medium' $(if ($scan) { 'Scan' } else { 'ExploitationAttempt' }) 'High' $tool 'The client names itself as the public tool. That shows an attempt, not its result.' @($tool.Ua | Select-Object -Unique -First 3)
        }
        if ($listed.Count) {
            $scan = -not @($listed | Where-Object { $_.Kind -notin '', 'InstanceInfo' }).Count
            & $new 'HALO-WEB-003' 'Listed address' 'Medium' $(if ($scan) { 'Scan' } else { 'ExploitationAttempt' }) 'Low' $listed 'Address that Halo saw run or scan for the exploit on 28 December 2026. Addresses change hands.' @($ip)
        }
        if ($sent.Count) {
            $hit = @($sent | Where-Object { ($_.Path -split '[\\/]')[-1] -match $ToolFileRx })
            $conf = if ($hit.Count -and @($hit | Where-Object Accepted).Count) { 'High' } elseif ($hit.Count -or @($sent | Where-Object { $_.Client -ne 'Browser' }).Count) { 'Moderate' } else { 'Low' }
            & $new 'HALO-WEB-001' 'Request for a SentItems folder' 'Medium' 'ExploitationAttempt' $conf $(if ($hit.Count) { $hit } else { $sent }) 'Halo calls this the strongest sign in the logs: normal use does not request this path. Look for the file on the server and in backups.' @('/Attachments/SentItems/')
        }
        if ($f8.Count) { & $new 'HALO-WEB-008' 'Exploit field name in a URL' 'Medium' 'ExploitationAttempt' 'Moderate' $f8 'Field names of the exploit, which are normally in the request body.' @($f8 | ForEach-Object { $_.Fields } | Select-Object -Unique) }
        if ($prev.Count) { & $new 'HALO-WEB-005' 'Template preview by a script' 'Medium' 'ExploitationAttempt' 'Low' $prev 'Step 3 of the exploit runs its files this way. Administrators preview templates in a browser.' @('POST /api/EmailTemplate/preview') }
        if ($vote.Count) { & $new 'HALO-WEB-007' 'Knowledge base vote by a script (CVE-2026-160778)' 'Medium' 'ExploitationAttempt' 'Low' $vote 'Second entry point. Whether the vote carried extra actions is only in the request body.' @('POST /api/kbarticle/vote') }
        if ($l.adm.Count) {
            $in = @(foreach ($x in $l.adm) { if ($x.Accepted) { $x } })
            if ($in.Count) { & $new 'HALO-WEB-009' 'Administrator check by a script' 'Medium' 'PostExploitation' 'Moderate' $in 'The tool asks for this administrator page to see if its new API key works. The server allowed it, shortly after a ticket post or vote of the same client. Check the API applications that were created at that time.' @('GET /api/SetupTabGroup') }
            else { & $new 'HALO-WEB-009' 'Administrator check by a script' 'Medium' 'ExploitationAttempt' 'Low' $l.adm.ToArray() 'The tool asks for this administrator page to see if its new API key works. The server refused it.' @('GET /api/SetupTabGroup') }
        }

        $pairs = New-Object System.Collections.Generic.List[object]
        for ($k = 1; $k -lt $tick.Count; $k++) {
            if ($tick[$k].Query -match 'includeallwarnings=true' -and $tick[$k].Accepted -and $tick[$k].Client -ne 'Browser' -and $tick[$k - 1].Query -notmatch 'includeallwarnings' -and ($tick[$k].Time - $tick[$k - 1].Time).TotalSeconds -le 10) { $pairs.Add($tick[$k]) }
        }
        if ($pairs.Count) { & $new 'HALO-WEB-006' 'Ticket post repeated with includeallwarnings' 'Medium' 'ExploitationAttempt' 'Low' $pairs.ToArray() 'Pattern that Huntress saw in one attack. An integration can do the same.' @('includeallwarnings=true') }
        # Info only: normal for integrations, useful next to other findings
        $posted = @(foreach ($x in $tick) { if ($x.Client -ne 'Browser' -and $x.Accepted) { $x } }); $burst = @()
        for ($k = 2; $k -lt $posted.Count; $k++) { if (($posted[$k].Time - $posted[$k - 2].Time).TotalSeconds -le 60) { $burst = $posted; break } }
        if ($burst.Count) { & $new 'HALO-WEB-004' 'Several ticket posts by a script' 'Info' 'SuspiciousActivity' 'Low' $burst 'Step 1 of the exploit looks like this, and so do integrations. Check that you know this client.' @('POST /api/Tickets') }
        if ($store.Count -ge 2) { & $new 'HALO-WEB-004' 'Stored emails posted by a script' 'Info' 'SuspiciousActivity' 'Low' $store 'Step 2 of the exploit looks like this, and so do integrations that send email.' @('POST /api/EmailStore') }

        $c = if ($timed.Count -ge 4) { Get-ExploitChain $timed $Minutes }
        if ($c) {
            $why = if ($c.Severity -eq 'High' -and $c.Preview.Status -eq '500') { 'The server accepted the first steps, and the preview ended with HTTP 500. The tool expects that: the renderer can crash after the code ran. No client was a browser.' } elseif ($c.Severity -eq 'High') { 'The server accepted every step and no client was a browser.' } elseif (-not $c.Accepted) { 'The server did not accept every step.' } elseif ($c.Browser) { 'At least one step came from a browser User-Agent, which can be copied.' } else { 'The log does not record the User-Agent.' }
            & $new 'HALO-CORR-001' 'Halo2Shell request sequence' $c.Severity $(if ($c.Severity -eq 'High') { 'PostExploitation' } else { 'ExploitationAttempt' }) 'Moderate' @($timed | Where-Object { $_.Time -ge $c.First.Time -and $_.Time -le $c.Preview.Time.AddSeconds(5) -and $_.Kind -in 'Ticket', 'Vote', 'Store', 'Preview' }) "The three requests the tool cannot skip, in order: $($c.Entries) entry post(s), $($c.Stores) stored email(s), then a template preview. $why" @('Ticket or vote', 'EmailStore', 'EmailTemplate/preview')
        }
        $read = @($sent | Where-Object { $_.Time -and $_.Accepted -and ($_.Path -split '[\\/]')[-1] -match $ToolFileRx } | Select-Object -First 200)
        if ($read.Count) { foreach ($p in $l.okPrev) {
            $back = @($read | Where-Object { [Math]::Abs(($_.Time - $p.Time).TotalMinutes) -le $Minutes })
            if ($back.Count) { & $new 'HALO-CORR-002' 'Template preview and read-back of a tool file' 'High' 'PostExploitation' 'High' (@($p) + $back | Sort-Object Time) 'The server ran a template preview and returned a file with a tool name to the same client.' @('EmailTemplate/preview', ($back[0].Path -split '[\\/]')[-1]); break }
        } }
    }
}
# Log folders whose oldest record is more than a day after the start of the window.
function Get-RetentionGap($Stats, [datetime]$Since) {
    $limit = $Since.ToUniversalTime().AddHours(24).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture)
    foreach ($g in @($Stats | Where-Object Oldest | Group-Object { Split-Path (($_.File -split '\|')[0]) -Parent })) {
        $o = @($g.Group.Oldest | Sort-Object)[0]
        if ([string]::CompareOrdinal($o, $limit) -gt 0) { "$($g.Name): oldest record $o UTC" }
    }
}

# ----------------------------------------------------------------- processes
# The rule a process start matches, or nothing. Used for events 4688 and Sysmon 1, running processes and EDR exports.
function Get-ProcessRuleMatch([string]$Parent, [string]$Image, [string]$CommandLine, [string]$ParentCommandLine, [string]$User, [string[]]$Pools, [string[]]$Roots) {
    $p = ($Parent -split '[\\/]')[-1]; $i = ($Image -split '[\\/]')[-1]
    $m = { param($r, $s, $c, $t) [pscustomobject]@{ Rule = $r; Severity = $s; Confidence = $c; Type = $(if ($s -eq 'High') { 'PostExploitation' } else { 'SuspiciousActivity' }); Text = $t } }
    if ($i -match '^h-[0-9a-f]{4,}\.exe$') { return & $m 'HALO-PROC-004' 'High' 'High' 'reverse shell helper of the tool' }
    if ($p -match '^h-[0-9a-f]{4,}\.exe$') { return & $m 'HALO-PROC-004' 'High' 'High' 'started by the reverse shell helper of the tool' }
    if ($Image -match $SentImageRx -or ($i -match $ShellRx -and $CommandLine -match $RunsStagedRx)) { return & $m 'HALO-PROC-001' 'High' 'High' 'run from a SentItems folder' }
    if ($i -match '^(conhost|werfault)\.exe$') { return }
    if ($p -eq 'wkhtmltoimage.exe') { return & $m 'HALO-PROC-002' 'High' 'High' 'started by the HTML renderer' }
    if ($p -eq 'sqlservr.exe' -and $i -match $ShellRx) { return & $m 'HALO-PROC-005' 'Medium' 'Moderate' 'started by the database engine' }
    $inRoot = { param($x) $x -and @($Roots | Where-Object { $_ -and $x.StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) }).Count -gt 0 }
    $names = { if ($CommandLine -match $StagedRunRx) { & $m 'HALO-PROC-001' 'Medium' 'Low' 'names a file with a tool name (an investigation does that too)' } }
    if ($p -ne 'w3wp.exe' -and -not (& $inRoot $Parent)) { return & $names }
    $halo = (& $inRoot $Parent) -or @($Pools | Where-Object { $_ -and ($User -match ('(^|\\)' + [regex]::Escape($_) + '$') -or $ParentCommandLine -match ('-ap\s+"?' + [regex]::Escape($_) + '"?(\s|$)')) }).Count -gt 0
    if ($i -match $ShellRx) {
        if ($halo) { return & $m 'HALO-PROC-003' 'High' 'Moderate' 'command started by the Halo web application' }
        return & $m 'HALO-PROC-003' 'Medium' 'Moderate' 'command started by a web worker; not shown to be the Halo application'
    }
    if ($p -eq 'w3wp.exe' -and $halo -and $i -notmatch '^(wkhtmltoimage|wkhtmltopdf|csc|vbc|cvtres|dotnet|w3wp)\.exe$' -and -not (& $inRoot $Image)) { & $m 'HALO-PROC-003' 'Medium' 'Low' 'unknown program started by the Halo web application' } else { & $names }
}
function Get-ProcessDetail($M, [string]$Source, [string]$Parent, [string]$Image, [string]$CommandLine, [string]$User) {
    $c = if ($CommandLine.Length -gt 400) { $CommandLine.Substring(0, 400) + '...' } else { $CommandLine }
    "$($M.Text) ($Source). $(if ($Parent) { $Parent } else { 'unknown parent' }) -> $Image$(if ($User) { ", user $User" }).$(if ($c) { " Command: $c" })"
}
# HALO-PS-001: a script that ran from the folder is strong; a script that only names such a file can be the investigation itself.
function Get-ScriptBlockRating([string]$Path, [string]$Text) {
    if ($Path -match $StagedRunRx) { [pscustomobject]@{ Severity = 'High'; Type = 'PostExploitation'; Confidence = 'High'; Name = $Matches[0]; Text = 'PowerShell ran' } }
    elseif ($Text -match $StagedRunRx) { [pscustomobject]@{ Severity = 'Medium'; Type = 'SuspiciousActivity'; Confidence = 'Low'; Name = $Matches[0]; Text = 'A PowerShell command names (an investigation does that too)' } }
}
# The command line in event 400 of the Windows PowerShell log. Windows writes that event by default, without any auditing.
function Get-StartedCommand([string]$Text) { [regex]::Match($Text, '(?m)^\s*HostApplication=([^\r\n]*)').Groups[1].Value }
function Test-RendererCrash($Evt) { $Evt.ProviderName -eq 'Application Error' -and @($Evt.Properties)[0].Value -eq 'wkhtmltoimage.exe' }
# HALO-NET-001: an outbound connection to the default port of the reverse shell.
function Get-PortSeverity([string]$Image) { if (($Image -split '[\\/]')[-1] -match '^(w3wp|wkhtmltoimage|sqlservr|powershell|pwsh|cmd|h-[0-9a-f]{4,})(\.exe)?$') { 'High' } else { 'Medium' } }

# ----------------------------------------------------------------- event logs
function Get-EvtData($Evt) {
    $d = @{}
    try { $x = New-Object System.Xml.XmlDocument; $x.XmlResolver = $null; $x.LoadXml($Evt.ToXml()); foreach ($n in $x.SelectNodes("//*[local-name()='EventData']/*[local-name()='Data']")) { $d[$n.GetAttribute('Name')] = $n.InnerText } } catch { $d['#error'] = '1' }
    $d
}
# Coverage state from the error a log read gives. Error IDs and types, not messages: those are translated.
function Get-EventErrorState($ErrorRecord) {
    $id = [string]$ErrorRecord.FullyQualifiedErrorId; $ex = $ErrorRecord.Exception.GetBaseException()
    if ($id -like 'NoMatchingEventsFound*') { 'No relevant events' }
    elseif ($ex -is [UnauthorizedAccessException] -or $id -like 'LogInfoUnavailable*') { 'Access denied' }
    elseif ($id -like 'NoMatchingLogsFound*' -or $ex.GetType().Name -eq 'EventLogNotFoundException') { 'Not available' }
    else { 'Read failed' }
}
# Reads the events of one log in the window and hands each to $OnEvent. Returns state, detail and count. $XPath replaces
# the ID filter for events that are too numerous to read one by one.
function Read-Events([string]$LogName, [int[]]$Id, [scriptblock]$OnEvent, [string]$XPath) {
    $r = [pscustomobject]@{ State = 'No relevant events'; Detail = ''; Count = 0 }
    try { $info = Get-WinEvent -ListLog $LogName -ErrorAction Stop } catch { $r.State = Get-EventErrorState $_; return $r }
    if (-not $info.IsEnabled) { $r.State = 'Not configured'; $r.Detail = 'the log is switched off'; return $r }
    $query = if ($XPath) { @{ LogName = $LogName; FilterXPath = $XPath } } else { @{ FilterHashtable = @{ LogName = $LogName; Id = $Id; StartTime = $Since } } }
    $stopped = @()
    try {
        $stopped = @(Get-WinEvent @query -ErrorAction Stop | ForEach-Object {
                if ($r.Count % 200 -eq 0 -and (Test-OverBudget 'Event logs')) { 'stop'; return }   # Select-Object ends the pipeline
                $r.Count++; $null = & $OnEvent $_
            } | Select-Object -First 1)
    } catch { $r.State = Get-EventErrorState $_ }
    if ($r.Count -and $r.State -eq 'No relevant events') { $r.State = 'Successfully inspected' }
    if ($r.Count) { $r.Detail = "$($r.Count) event(s)" }
    if ($stopped.Count) { $r.State = 'Incomplete'; $r.Detail = "$($r.Count) event(s) read, then the -MaxMinutes budget ran out"; return $r }
    if ($r.State -in 'Successfully inspected', 'No relevant events') {
        try { $o = @(Get-WinEvent -LogName $LogName -Oldest -MaxEvents 1 -ErrorAction Stop)[0].TimeCreated } catch { $o = $null }
        if ($o -and $o -gt $Since) { $r.State = 'Incomplete'; $r.Detail = "$($r.Detail) the oldest event in the log is from $(ConvertTo-UtcText $o), after the start of the window".Trim() }
    }
    $r
}

# ----------------------------------------------------------------- Halo evidence import (docs/EVIDENCE-EXPORT.md)
$EvidenceSchema = [ordered]@{
    'instance.csv'              = @{ Need = 'version', 'channel', 'internet_exposed', 'export_from_utc', 'exported_at_utc'; May = @('upgraded_at_utc'); Dates = 'export_from_utc', 'exported_at_utc', 'upgraded_at_utc'; Label = 'instance facts' }
    'api_applications.csv'      = @{ Need = 'description', 'creation_date', 'createdby_agent_id', 'AgentId', 'apiKey1LastUseDate', 'apiKey2LastUseDate'; May = @('application_name'); Dates = 'creation_date', 'apiKey1LastUseDate', 'apiKey2LastUseDate'; Label = 'API applications' }
    'marker_records.csv'        = @{ Need = 'source_table', 'record_id', 'record_date', 'marker'; May = @(); Dates = @('record_date'); Label = 'marker records' }
    'sql_custom_fields.csv'     = @{ Need = 'fiid', 'finame'; May = @(); Dates = @(); Label = 'custom SQL fields' }
    'agent_password_resets.csv' = @{ Need = 'unum', 'LastPasswordReset'; May = @(); Dates = @('LastPasswordReset'); Label = 'agent password changes' }
    'control_changes.csv'       = @{ Need = 'adate', 'aunum', 'avalue'; May = @(); Dates = @('adate'); Label = 'setting changes' }
    'edr_processes.csv'         = @{ Need = 'timestamp_utc', 'parent_image', 'image', 'command_line', 'user'; May = @(); Dates = @('timestamp_utc'); Label = 'EDR process export'; Optional = $true }
}
$DateFormats = [string[]]('yyyy-MM-dd', 'yyyy-MM-dd HH:mm', 'yyyy-MM-dd HH:mm:ss', 'yyyy-MM-dd HH:mm:ss.FFFFFFF', "yyyy-MM-dd'T'HH:mm:ss", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF", "yyyy-MM-dd'T'HH:mm:ssK", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK")
function ConvertTo-EvidenceDate([string]$Text) {
    $d = [datetime]::MinValue
    if ([datetime]::TryParseExact($Text.Trim(), $DateFormats, [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal, AdjustToUniversal', [ref]$d)) { $d }
}
# Column names and delimiter from the first line. Excel in many countries writes ";" instead of ",".
function Get-CsvHeader([string]$Path) {
    $r = New-Object IO.StreamReader($Path, [Text.Encoding]::UTF8)
    try { $b = New-Object char[] 4096; $n = $r.ReadBlock($b, 0, $b.Length); $line = ([string]::new($b, 0, $n) -split "\r?\n", 2)[0] } finally { $r.Dispose() }
    $d = if ($line.Split(';').Count -gt $line.Split(',').Count) { ';' } else { ',' }
    [pscustomobject]@{ Delimiter = $d; Names = @($line.Split($d) | ForEach-Object { $_.Trim().Trim('"').Trim() } | Where-Object { $_ }) }
}
# Rows of one export with dates parsed, or Problem. A file that does not fit its description exactly is rejected as a whole:
# an extra column may hold a secret, and a half-read file would look complete. Messages never repeat a value.
function Import-EvidenceFile([string]$Path, $Schema) {
    $out = [pscustomobject]@{ Rows = @(); Problem = '' }
    try {
        if ((Get-Item -LiteralPath $Path).Length -gt 50MB) { $out.Problem = 'larger than 50 MB'; return $out }
        $h = Get-CsvHeader $Path
        if (-not $h.Names.Count) { $out.Problem = 'empty: write the header line when there are no rows'; return $out }
        $miss = @($Schema.Need | Where-Object { $_ -notin $h.Names }); $extra = @($h.Names | Where-Object { $_ -notin $Schema.Need -and $_ -notin $Schema.May })
        if ($miss.Count) { $out.Problem = "missing column(s): $($miss -join ', ')"; return $out }
        if ($extra.Count) { $out.Problem = "$($extra.Count) column(s) that are not in the specification: export only the listed columns"; return $out }
        if (@($h.Names | Sort-Object -Unique).Count -ne $h.Names.Count) { $out.Problem = 'a column name occurs twice'; return $out }
        $rows = New-Object System.Collections.Generic.List[object]; $n = 1
        foreach ($r in Import-Csv -LiteralPath $Path -Delimiter $h.Delimiter -Encoding UTF8) {
            $n++; if ($n -gt 200001) { $out.Problem = 'more than 200,000 rows'; return $out }
            $o = [ordered]@{ Line = $n }
            foreach ($c in $h.Names) {
                $v = $r.$c
                if ($null -eq $v) { $out.Problem = "row ${n}: too few columns"; return $out }
                $v = ([string]$v).Trim(); if ($v -eq 'NULL') { $v = '' }
                if ($v.Length -gt $(if ($c -eq 'command_line') { 8192 } else { 512 })) { $out.Problem = "row ${n}: '$c' is too long"; return $out }
                if ($c -in $Schema.Dates -and $v) { $v = ConvertTo-EvidenceDate $v; if (-not $v) { $out.Problem = "row ${n}: '$c' is not a date like 2026-12-28 09:15:00"; return $out }; if ($v.Year -lt 2000) { $v = '' } } # Halo stores "no date" as 1899-12-30
                $o[$c] = $v
            }
            $rows.Add([pscustomobject]$o)
        }
        $out.Rows = $rows.ToArray()
    } catch { $out.Problem = "could not be read ($($_.Exception.GetBaseException().GetType().Name))" }
    $out
}
# Checks on values that the schema alone does not cover.
function Get-EvidenceProblem([string]$Name, $Rows) {
    if ($Name -eq 'instance.csv') {
        foreach ($r in $Rows) {
            if ($r.internet_exposed -notin 'yes', 'no', 'unknown') { return "row $($r.Line): internet_exposed must be yes, no or unknown" }
            if ($r.channel -notin 'stable', 'beta', 'release candidate', 'unknown') { return "row $($r.Line): channel must be stable, beta, release candidate or unknown" }
            if ($r.export_from_utc -isnot [datetime] -or $r.exported_at_utc -isnot [datetime]) { return "row $($r.Line): export_from_utc and exported_at_utc are required" }
        }
        if (-not @($Rows).Count) { return 'no row' }
    }
    if ($Name -eq 'marker_records.csv') { foreach ($r in $Rows) { if ($r.marker -notin $DbMarkers) { return "row $($r.Line): unknown marker name" } } }
}
# END FUNCTIONS

# ================================================================= start
# Sets the exit code when asked. A parameter problem is 3 (nothing was checked), never 1, which means "findings".
function Stop-Hunt([string]$Message) {
    $m = Protect-Evidence $Message
    Write-Output (ConvertTo-Json -InputObject ([ordered]@{ verdict = 'CoverageGap'; exitCode = 3; high = 0; medium = 0; exposure = 0; gaps = 1; partial = $true; error = $m; host = $env:COMPUTERNAME; version = $ScriptVersion; report = $null }) -Compress)
    if (-not $SummaryOnly) { Write-Warning $m }
    exit $(if ($RemediationsExitCode) { 1 } else { 3 })
}
# 32-bit PowerShell on 64-bit Windows sees a redirected System32 and registry: run again in 64-bit, in readable text.
$wow64Gap = $false
if (-not [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem -and -not $OfflineOnly) {
    $ps64 = "$env:windir\sysnative\WindowsPowerShell\v1.0\powershell.exe"
    $q = { param($s) "'" + ([string]$s).Replace("'", "''") + "'" }
    $parts = foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { "-${k}:`$$(([bool]$v).ToString().ToLowerInvariant())" } elseif ($v -is [datetime]) { "-$k $(& $q $v.ToString('o'))" } elseif ($v -is [array]) { "-$k $((@($v) | ForEach-Object { & $q $_ }) -join ',')" } else { "-$k $(& $q $v)" }
    }
    $cmd = "Set-Location -LiteralPath $(& $q (Get-Location -PSProvider FileSystem).ProviderPath); & $(& $q $PSCommandPath) $($parts -join ' '); exit `$LASTEXITCODE"
    if ($PSCommandPath -and (Test-Path -LiteralPath $ps64) -and $cmd.IndexOf('"') -lt 0 -and $cmd.Length -lt 30000) {
        & $ps64 -NoProfile -NonInteractive -ExecutionPolicy (Get-ExecutionPolicy) -Command $cmd
        exit $LASTEXITCODE
    }
    $wow64Gap = $true
}
$LogPath = @(Expand-PathList $LogPath); $HaloRoot = @(Expand-PathList $HaloRoot); $HaloReportsPath = @(Expand-PathList $HaloReportsPath)
$problem = Get-ParameterProblem @{ OnlyIisLogs = $OnlyIisLogs; OfflineOnly = $OfflineOnly; LogPath = $LogPath; HaloRoot = $HaloRoot; HaloReportsPath = $HaloReportsPath; HaloEvidencePath = $HaloEvidencePath; Since = $Since; OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir) }
if ($problem) { Stop-Hunt $problem }
$privateHashes = @()
if ($PrivateIocFile) { try { $privateHashes = @(Read-PrivateIocFile $PrivateIocFile) } catch { Stop-Hunt $_.Exception.Message } }
try {
    if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force -ErrorAction Stop | Out-Null }
    $OutDir = (Resolve-Path -LiteralPath $OutDir -ErrorAction Stop).ProviderPath
} catch { Stop-Hunt '-OutDir cannot be created or opened.' }

if ($MaxMinutes) { $script:BudgetMs = [Math]::Max(30, $MaxMinutes * 60 - 30) * 1000 }   # 30 s kept back for the report
foreach ($r in @($ExcludeRule | ForEach-Object { $_ -split '\s*,\s*' } | Where-Object { $_ })) { $script:ExcludedRules[$r.ToUpperInvariant()] = @{ High = 0; Medium = 0; Info = 0 } }
$mode = if ($OnlyIisLogs) { 'logsOnly' } elseif ($OfflineOnly) { 'offline' } else { 'host' }
$onHost = $mode -eq 'host'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$runId = [guid]::NewGuid().ToString()
$csvPath = Join-Path $OutDir ('Valystrum-Halo2Shell-Hunt_{0}_{1}.csv' -f $env:COMPUTERNAME, $ScriptStart.ToString('yyyyMMdd-HHmmss', [Globalization.CultureInfo]::InvariantCulture))
$gaps = New-Object System.Collections.Generic.List[string]
$sites = @(); $installs = @(); $haloPools = @(); $haloFolders = @(); $evidence = @{}; $webRecords = @(); $webFindings = @()
$hostChanges = New-Object System.Collections.Generic.List[object]   # Time, What, Detail: rated in the last step
$attempts = 0; $finished = $false; $otherDetections = 0; $withCmd = 0
# Runs one step. An error in a step is a gap, not the end of the run. The body runs in the scope of this function, so what a
# later step needs is assigned to $script: variables.
function Invoke-Step([string]$Name, [scriptblock]$Body) {
    if (Test-OverBudget $Name) { Set-Coverage "Step: $Name" 'Incomplete' 'skipped, the -MaxMinutes budget ran out'; return }
    Write-Section $Name
    try { . $Body } catch { Set-Coverage "Step: $Name" 'Read failed' "stopped by an error ($($_.Exception.GetBaseException().GetType().Name), line $($_.InvocationInfo.ScriptLineNumber))" }
}

Write-Host "$ToolName v$ScriptVersion - Copyright (c) 2026 Valystrum and contributors - MIT License" -ForegroundColor Cyan
Write-Host "Halo2Shell (CVE-2026-160777, CVE-2026-160778). Mode: $mode. Window: $(ConvertTo-UtcText $Since) to now. Indicators as of $CatalogueAsOf." -ForegroundColor Cyan
if ($onHost -and -not $isAdmin) { Write-Warning 'Not running elevated: the Security log, the IIS configuration and some folders cannot be read. Run as Administrator.' }

try {
if ($mode -ne 'logsOnly') {
# ================================================================= 1. evidence files (first: they can hold the version)
Invoke-Step '1. Halo evidence exports' {
    foreach ($name in $EvidenceSchema.Keys) {
        $sc = $EvidenceSchema[$name]; $src = "Halo export: $($sc.Label)"
        $path = if ($HaloEvidencePath) { Join-Path $HaloEvidencePath $name }
        if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { Set-Coverage $src 'Not available' $(if ($HaloEvidencePath) { "$name is not in the evidence folder" } else { 'no -HaloEvidencePath: the Halo database was not checked' }) -Optional:([bool]$sc.Optional); continue }
        $imp = Import-EvidenceFile $path $sc
        if (-not $imp.Problem) { $imp.Problem = Get-EvidenceProblem $name $imp.Rows }
        if ($imp.Problem) { Set-Coverage $src 'Read failed' "$name rejected: $($imp.Problem)"; continue }
        $evidence[$name] = $imp.Rows
        Set-Coverage $src $(if ($imp.Rows.Count) { 'Successfully inspected' } else { 'No relevant events' }) "$($imp.Rows.Count) row(s)"
    }
    $inst = @($evidence['instance.csv'])[0]
    $dbFiles = 'marker_records.csv', 'agent_password_resets.csv', 'control_changes.csv', 'api_applications.csv', 'sql_custom_fields.csv'
    if ($inst -and $inst.export_from_utc -gt $Since.ToUniversalTime().AddHours(24)) { Set-Coverage 'Halo export window' 'Incomplete' "the export starts at $(ConvertTo-UtcText $inst.export_from_utc), after the start of the hunt window" }
    elseif (-not $inst -and @($dbFiles | Where-Object { $evidence.ContainsKey($_) }).Count) { Set-Coverage 'Halo export window' 'Incomplete' 'without instance.csv the period of the export is not known' }

    $extra = { param($file, $row, $time, $ind) @{ Time = $(if ($time -is [datetime]) { $time }); SourceFile = $file; SourceLineNumber = $row.Line; MatchedIndicators = $ind } }
    $apps = @($evidence['api_applications.csv'] | Where-Object { $_ }); $newApps = 0
    foreach ($a in $apps) {
        $name = if ($a.PSObject.Properties['application_name']) { [string]$a.application_name } else { '' }
        $hit = @($DbMarkers | Where-Object { "$($a.description)|$name".IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 })
        $used = @($a.apiKey1LastUseDate, $a.apiKey2LastUseDate | Where-Object { $_ -is [datetime] } | Sort-Object)
        $text = "created $(if ($a.creation_date -is [datetime]) { ConvertTo-UtcText $a.creation_date } else { 'on an unknown date' }) by agent '$($a.createdby_agent_id)', acts as agent '$($a.AgentId)', key last used $(if ($used.Count) { ConvertTo-UtcText $used[-1] } else { 'never or unknown' })."
        if ($hit.Count) { Add-Finding 'API application with a tool name' 'High' "An API application carries a default name of the tool: $text" -EvidenceType PostExploitation -Confidence High -RuleId 'HALO-DB-001' -Extra (& $extra 'api_applications.csv' $a $a.creation_date $hit) }
        elseif ($a.creation_date -isnot [datetime] -or $a.creation_date -ge $Since.ToUniversalTime()) {
            $newApps++
            Add-Finding 'New API application' 'Medium' "Check that an administrator created '$(Protect-Evidence $a.description 80)': $text The attacker can change every default name." -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-DB-002' -Extra (& $extra 'api_applications.csv' $a $a.creation_date $null)
        }
    }
    if ($apps.Count) { Add-Finding 'API applications' 'Info' "$($apps.Count) API application(s) in the export, $newApps created in the window. Halo advises reviewing every row, not only the names of the tool." -EvidenceType Context -Confidence Low }
    foreach ($r in @($evidence['marker_records.csv'] | Where-Object { $_ })) { Add-Finding 'Record with a tool name in the Halo database' 'High' "Table $($r.source_table), record $($r.record_id). Halo: any such row is a sign that the tool ran." -EvidenceType PostExploitation -Confidence High -RuleId 'HALO-DB-003' -Extra (& $extra 'marker_records.csv' $r $r.record_date $r.marker) }
    $sql = @($evidence['sql_custom_fields.csv'] | Where-Object { $_ })
    foreach ($r in $sql) { if ($r.finame -match 'HALOPSA') { Add-Finding 'Custom field with a tool name' 'High' "Custom field $($r.fiid) runs SQL and has a default name of the tool." -EvidenceType PostExploitation -Confidence High -RuleId 'HALO-DB-003' -Extra (& $extra 'sql_custom_fields.csv' $r $null 'HALOPSA_OP_SQL') } }
    if ($sql.Count) { Add-Finding 'Custom fields that run SQL' 'Info' "$($sql.Count) custom field(s) run SQL. Check that each one is yours: IDs $((@($sql.fiid) | Select-Object -First 30) -join ', ')." -EvidenceType Context -Confidence Low -RuleId 'HALO-DB-004' }
    $pw = @($evidence['agent_password_resets.csv'] | Where-Object { $_ -and $_.LastPasswordReset -is [datetime] -and $_.LastPasswordReset -ge $Since.ToUniversalTime() })
    foreach ($r in $pw) { $hostChanges.Add([pscustomobject]@{ Time = $r.LastPasswordReset; What = 'Agent password'; Detail = "password of agent $($r.unum) changed" }) }
    if ($pw.Count) { Add-Finding 'Agent password changes' 'Info' "$($pw.Count) agent password(s) changed in the window. Check that each agent made the change: agents $((@($pw.unum) | Select-Object -First 30) -join ', ')." -EvidenceType Context -Confidence Low -RuleId 'HALO-DB-005' }
    $ctl = @($evidence['control_changes.csv'] | Where-Object { $_ -and $_.adate -is [datetime] -and $_.adate -ge $Since.ToUniversalTime() })
    foreach ($r in $ctl) {
        $hostChanges.Add([pscustomobject]@{ Time = $r.adate; What = 'Halo setting'; Detail = "setting '$(Protect-Evidence $r.avalue 80)' changed by agent $($r.aunum)" })
        if ($r.avalue -match 'report.*(path|folder|dir)|(path|folder|dir).*report') { Add-Finding 'Reports folder setting changed' 'Medium' "Setting '$(Protect-Evidence $r.avalue 80)' changed by agent $($r.aunum). It decides where attachments are written; the tool changes settings before it writes files." -EvidenceType SuspiciousActivity -Confidence Moderate -RuleId 'HALO-DB-006' -Extra (& $extra 'control_changes.csv' $r $r.adate 'reports folder') }
        if ($r.avalue -match 'allowpasswordoverride') { Add-Finding 'Password override setting changed' 'Medium' "Setting '$(Protect-Evidence $r.avalue 80)' changed by agent $($r.aunum). The tool can only reset an administrator password when it is on." -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-DB-006' -Extra (& $extra 'control_changes.csv' $r $r.adate 'rallowpasswordoverride') }
    }
    if ($ctl.Count) { Add-Finding 'Halo setting changes' 'Info' "$($ctl.Count) setting change(s) in the window. Check that a person made each one, at a time they were working." -EvidenceType Context -Confidence Low -RuleId 'HALO-DB-006' }
}

# ================================================================= 2. installation and version
Invoke-Step '2. Halo installation and version' {
    $ahc = "$env:windir\System32\inetsrv\config\applicationHost.config"
    if (-not $onHost) { Set-Coverage 'IIS configuration' 'Not available' 'this computer is not inspected (-OfflineOnly)' -Optional }
    elseif (Test-Path -LiteralPath $ahc -ErrorAction SilentlyContinue) {
        try { $script:sites = @(Get-IisSites ([IO.File]::ReadAllText($ahc))); Set-Coverage 'IIS configuration' 'Successfully inspected' "$($sites.Count) site(s)" }
        catch { Set-Coverage 'IIS configuration' $(if ($_.Exception.GetBaseException() -is [UnauthorizedAccessException]) { 'Access denied' } else { 'Read failed' }) 'applicationHost.config' }
    } elseif (-not $isAdmin) { Set-Coverage 'IIS configuration' 'Access denied' 'applicationHost.config is absent, or hidden from a session that is not elevated' }
    else { Set-Coverage 'IIS configuration' 'Not available' 'IIS is not installed on this computer' }
    $script:installs = @(if ($onHost) { Find-HaloInstalls $sites $HaloRoot } else { foreach ($h in $HaloRoot) { [pscustomobject]@{ Folder = $h.TrimEnd('\'); Pools = @(); Why = '-HaloRoot' } } })
    $script:haloFolders = @($installs | ForEach-Object { $_.Folder }); $script:haloPools = @($installs | ForEach-Object { $_.Pools } | Sort-Object -Unique)
    if ($installs.Count) { Set-Coverage 'Halo installation' 'Successfully inspected' "$($installs.Count) found" } else { Set-Coverage 'Halo installation' 'Not available' 'no Halo installation found: name its folder with -HaloRoot' }
    $told = @($evidence['instance.csv'] | Where-Object { $_ }); $states = New-Object System.Collections.Generic.List[string]
    $report = { param($what, $v, $src)
        $states.Add($v.State); $vs = if ($v.Versions.Count) { $v.Versions -join ', ' } else { 'not found' }
        switch ($v.State) {
            'Affected' { Add-Finding 'Affected Halo version' 'High' "$what has version $vs ($src). Fixed: 2.250.115 (stable), 2.264.9 (beta)." -EvidenceType Exposure -Confidence High -RuleId 'HALO-VER-001' -Extra @{ MatchedIndicators = $v.Versions } }
            'Conflict' { Add-Finding 'Halo version unclear' 'Medium' "$what shows different versions: $vs ($src). At least one is affected or not recognised. Check the About window in Halo." -EvidenceType Exposure -Confidence Low -RuleId 'HALO-VER-001' -Extra @{ MatchedIndicators = $v.Versions } }
            'Fixed'    { Add-Finding 'Halo version' 'Info' "$what has version $vs ($src), which holds the fixes. That says nothing about the time before the upgrade: patching does not remove an attacker who is already in." -EvidenceType Context -Confidence Moderate }
            default    { Add-Finding 'Halo version' 'Info' "$what`: version unknown ($vs, channel $($v.Channel)). Unknown is not fixed: check the About window in Halo." -EvidenceType Context -Confidence Low }
        } }
    foreach ($x in $installs) {
        $files = @(Get-HaloFileVersions $x.Folder); $x | Add-Member -NotePropertyName Files -NotePropertyValue $files
        # The operator's version belongs to an installation only when there is one of each
        $fromAdmin = if ($told.Count -eq 1 -and $installs.Count -eq 1) { $told[0] }
        $v = Resolve-HaloVersion @(@($files | ForEach-Object { $_.Version }) + @(if ($fromAdmin) { $fromAdmin.version })) $(if ($fromAdmin -and $fromAdmin.channel -ne 'unknown') { $fromAdmin.channel })
        & $report "$($x.Folder) ($($x.Why))" $v $(if ($files.Count -and $fromAdmin) { 'file metadata and instance.csv' } elseif ($fromAdmin) { 'instance.csv, supplied by the operator' } else { 'file metadata' })
    }
    if (-not ($told.Count -eq 1 -and $installs.Count -eq 1)) { foreach ($t in $told) { & $report "Instance in instance.csv row $($t.Line)" (Resolve-HaloVersion @($t.version) $(if ($t.channel -ne 'unknown') { $t.channel })) 'supplied by the operator' } }
    if (-not $states.Count -or $states -contains 'Unknown' -or $states -contains 'Conflict') { Set-Coverage 'Halo version' 'Incomplete' 'the version of at least one installation is not known. Supply it in instance.csv' }
    else { Set-Coverage 'Halo version' 'Successfully inspected' "$($states.Count) installation(s)" }
    $exp = @($told | ForEach-Object { "$($_.internet_exposed)$(if ($_.PSObject.Properties['upgraded_at_utc'] -and $_.upgraded_at_utc -is [datetime]) { ", upgraded $(ConvertTo-UtcText $_.upgraded_at_utc)" })" })
    $cut = [datetime]::new(2026, 12, 28, 8, 0, 0, [DateTimeKind]::Utc)
    $late = @($told | Where-Object { $_.internet_exposed -eq 'yes' -and -not ($_.PSObject.Properties['upgraded_at_utc'] -and $_.upgraded_at_utc -is [datetime] -and $_.upgraded_at_utc -le $cut) }).Count
    Add-Finding 'Internet exposure before the upgrade' 'Info' $(if ($exp.Count) { "Supplied by the operator: $($exp -join '; ').$(if ($late) { ' Halo: keep a server that was public and unpatched after 2026-12-28 08:00 UTC offline until it is checked. Going by these facts, that applies here.' })" } else { 'Unknown. This script does not derive it from open ports. Halo advises every self-hosted customer to run the checks, whatever the date of the upgrade.' }) -EvidenceType Context -Confidence Low
}

# ================================================================= 3. SentItems folders
Invoke-Step '3. SentItems and Halo folders' {
    $roots = @(@($HaloReportsPath) + @($haloFolders) + @(if ($onHost) { 'C:\Halo', 'D:\Halo' | Where-Object { Test-Path -LiteralPath $_ } }) | Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
    # a folder inside another one of the list would be walked twice
    $roots = @($roots | Where-Object { $r = $_; -not @($roots | Where-Object { $r -ne $_ -and $r.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count })
    $sentDirs = @(); $notes = @(); $seen = 0; $newPages = 0
    foreach ($root in $roots) {
        $w = Get-BoundedFiles $root "$SentRiskyRx|^web\.config$" 'SentItems and Halo folders'
        $notes += @($w.Notes); $sentDirs += @($w.SentItems); $seen += $w.Seen
        foreach ($f in $w.Files) {
            if ($f.FullName -match '\\SentItems\\') {
                $mark = $null; if ($f.Name -eq 'web.config') { $mark = Test-FileMarker $f.FullName $ConfigMarker; if ($null -eq $mark) { $notes += "could not read $($f.FullName)" } }
                $rate = Get-SentFileRating $f.Name ([bool]$mark); if (-not $rate) { continue }
                $hash = Get-Sha256 $f.FullName; $x = @{ Time = $f.CreationTimeUtc; SourceFile = $f.FullName; MatchedIndicators = @($f.Name, $(if ($hash) { "sha256:$hash" })) }
                $when = "Created $(ConvertTo-UtcText $f.CreationTimeUtc), written $(ConvertTo-UtcText $f.LastWriteTimeUtc), $($f.Length) bytes."
                Add-Finding 'File in a SentItems folder' $rate.Severity "$($f.FullName): $($rate.Text). $when" -EvidenceType $(if ($rate.Severity -eq 'High') { 'PostExploitation' } else { 'SuspiciousActivity' }) -Confidence $rate.Confidence -RuleId $rate.Rule -Extra $x
                if ($hash -and $hash -in $privateHashes) { Add-Finding 'Private indicator' 'High' "$($f.FullName) matches a hash from -PrivateIocFile. $when" -EvidenceType PostExploitation -Confidence High -RuleId 'HALO-FILE-005' -Extra $x }
            } elseif ($f.Name -match '\.(aspx|ashx|asmx|asp|php)$' -and @($haloFolders | Where-Object { $f.FullName.StartsWith("$_\", [StringComparison]::OrdinalIgnoreCase) }).Count -and ($f.CreationTimeUtc -ge $Since.ToUniversalTime() -or $f.LastWriteTimeUtc -ge $Since.ToUniversalTime()) -and ++$newPages -le 50) {
                Add-Finding 'New server page in a Halo folder' 'Medium' "$($f.FullName) was created $(ConvertTo-UtcText $f.CreationTimeUtc), written $(ConvertTo-UtcText $f.LastWriteTimeUtc). Halo runs on ASP.NET Core and does not use this file type." -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-FILE-004' -Extra @{ Time = $f.CreationTimeUtc; SourceFile = $f.FullName }
            }
        }
    }
    $hard = @($notes | Where-Object { $_ -notlike 'reparse point*' })
    if ($hard.Count) { Set-Coverage 'Halo folders' 'Incomplete' "$($hard.Count) problem(s): $(($hard | Select-Object -First 5) -join '; ')" } elseif ($seen) { Set-Coverage 'Halo folders' 'Successfully inspected' "$seen file(s) looked at" } else { Set-Coverage 'Halo folders' 'Not available' 'no Halo folder to look in' }
    if (@($notes | Where-Object { $_ -like 'reparse point*' }).Count) { Set-Coverage 'Halo folders behind links' 'Incomplete' "not followed: $((@($notes | Where-Object { $_ -like 'reparse point*' }) | Select-Object -First 5) -join '; '). Name the target with -HaloReportsPath if it holds Halo data" }
    # Halo keeps the folder under its reports folder, a setting in the database that this script does not read
    if ($HaloReportsPath.Count -and $sentDirs.Count) { Set-Coverage 'SentItems folder' 'Successfully inspected' "$($sentDirs.Count) folder(s)" }
    elseif ($sentDirs.Count) { Set-Coverage 'SentItems folder' 'Incomplete' "found $($sentDirs.Count) folder(s), but the reports folder of Halo is not confirmed: name it with -HaloReportsPath" }
    else { Set-Coverage 'SentItems folder' 'Not available' $(if ($HaloReportsPath.Count) { 'no Attachments\SentItems under -HaloReportsPath: check the reports folder setting in Halo' } else { 'not found: name the reports folder of Halo with -HaloReportsPath' }) }
    if ($sentDirs.Count) { Add-Finding 'SentItems folders' 'Info' "Looked in $(($sentDirs | Select-Object -First 10) -join '; '). The tool deletes its files, so an empty result does not clear the server." -EvidenceType Context -Confidence Low }
}
}

# ================================================================= 4. web logs
Invoke-Step '4. IIS, HTTPERR and proxy logs' {
    $dirs = @(); $logNotes = @(); $offline = $LogPath.Count -gt 0
    if ($offline) { $dirs = $LogPath } elseif (-not $OfflineOnly) {
        if ($OnlyIisLogs) { try { $script:sites = @(Get-IisSites ([IO.File]::ReadAllText("$env:windir\System32\inetsrv\config\applicationHost.config"))) } catch { $logNotes += 'the IIS configuration could not be read: only the default log folders were used' } }
        $dirs = @(@($sites | ForEach-Object { $_.LogDir }) + "$env:SystemDrive\inetpub\logs\LogFiles")
        $http = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
        $dirs += $(if ($http -and $http.PSObject.Properties['ErrorLoggingDir'] -and $http.ErrorLoggingDir) { Join-Path ([Environment]::ExpandEnvironmentVariables(($http.ErrorLoggingDir -replace '^\\SystemRoot', $env:windir))) 'HTTPERR' } else { "$env:windir\System32\LogFiles\HTTPERR" })
        $dirs = @($dirs | Where-Object { $_ -and (Test-Path -LiteralPath $_ -ErrorAction SilentlyContinue) } | ForEach-Object { $_.TrimEnd('\') } | Sort-Object -Unique)
        $off = @($sites | Where-Object { -not $_.LogOn -or $_.LogFormat -ne 'W3C' })
        if ($off.Count) { Set-Coverage 'IIS logging' 'Not configured' "no W3C log for site(s) $((@($off.Name) | Select-Object -First 5) -join ', ')" }
    }
    $files = @(); $older = @{}; $paths = @{}
    foreach ($d in $dirs) {
        $w = Get-BoundedFiles $d $(if ($offline) { '\.(log|gz|zip|csv)$' } else { '\.(log|gz|zip)$' }) 'Web logs'; $logNotes += @($w.Notes)
        foreach ($f in $w.Files) {
            if ($f.Name -like 'Valystrum-*' -or $paths.ContainsKey($f.FullName)) { continue }; $paths[$f.FullName] = $true
            # a live log that was last written before the window has nothing in it, but shows that the logs go back far enough
            if (-not $offline -and $f.LastWriteTime -lt $Since) { $older[$f.DirectoryName] = $true } else { $files += $f }
        }
    }
    $script:webRecords = @(if ($files.Count) { Read-WebLogs $files $Since })
    $script:webFindings = @(if ($webRecords.Count) { Get-WebFindings $webRecords $CorrelationMinutes })
    $order = @{ High = 0; Medium = 1; Info = 2 }
    foreach ($x in @($webFindings | Sort-Object { $order[$_.Severity] }, Rule, @{ Expression = { $_.Count }; Descending = $true })) { Add-Finding $x.Check $x.Severity $x.Detail -EvidenceType $x.Type -Confidence $x.Confidence -RuleId $x.Rule -Extra $x.Extra }
    $kept = @($webFindings | Where-Object { $_.Type -in 'Scan', 'ExploitationAttempt', 'PostExploitation' -and $_.Severity -ne 'Info' -and -not $script:ExcludedRules.ContainsKey($_.Rule) })
    $script:attempts = @($kept | Where-Object { $_.Type -ne 'Scan' } | ForEach-Object { $_.Records } | ForEach-Object { "$($_.File)|$($_.Line)" } | Sort-Object -Unique).Count

    $isErr = { param($s) ($s.File -split '[\\/|]')[-1] -like 'httperr*' }
    $w3c = @($script:LogStats | Where-Object { -not (& $isErr $_) }); $herr = @($script:LogStats | Where-Object { & $isErr $_ })
    $spanOf = { param($s) $a = @($s.First | Where-Object { $_ } | Sort-Object); $b = @($s.Last | Where-Object { $_ } | Sort-Object); "$(@($s).Count) file(s), $([long]($s | Measure-Object InWindow -Sum).Sum) request(s) in the window$(if ($a.Count) { ", $($a[0]) to $($b[-1]) UTC" })" }
    if ($w3c.Count) { Set-Coverage 'Web logs (IIS or proxy)' $(if (($w3c | Measure-Object InWindow -Sum).Sum) { 'Successfully inspected' } else { 'Incomplete' }) $(& $spanOf $w3c) } else { Set-Coverage 'Web logs (IIS or proxy)' 'Not available' 'no log was read' }
    if ($herr.Count) { Set-Coverage 'HTTPERR logs' 'Successfully inspected' (& $spanOf $herr) } else { Set-Coverage 'HTTPERR logs' 'Not available' 'no log was read' -Optional }
    $late = @(Get-RetentionGap $w3c $Since | Where-Object { -not $older.ContainsKey(($_ -replace ': oldest record .*$', '')) })
    if ($late.Count) { Set-Coverage 'Web log retention' 'Incomplete' "the logs do not reach back to the start of the window. $(($late | Select-Object -First 5) -join '; ')" }
    $all = @($script:LogIssues) + @($logNotes)
    if ($all.Count) { Set-Coverage 'Web log reading' 'Incomplete' "$($all.Count) problem(s): $(($all | Select-Object -First 6 | ForEach-Object { ($_ -split '[\\/]')[-1] }) -join '; ')" }
    if (@($webRecords | Where-Object { -not $_.Attributed }).Count) { Set-Coverage 'Client addresses' 'Incomplete' 'requests came from private addresses, probably a proxy: log X-Forwarded-For or add the log of the proxy' }
    if ($script:LogDuplicates) { Add-Finding 'Duplicate log lines' 'Info' "$($script:LogDuplicates) line(s) that were in more than one copy of a log were counted once." -EvidenceType Context -Confidence Low }
    Add-Finding 'Web logs' 'Info' "$($files.Count) file(s) read, $($webRecords.Count) request(s) to the endpoints of interest. IIS does not log request bodies or API keys, so one line cannot be told apart from normal use." -EvidenceType Context -Confidence Low
}

if ($mode -ne 'logsOnly') {
# ================================================================= 5. processes and event logs
$addProcess = { param($src, $time, $parent, $image, $cmd, $pcmd, $user)
    $m = Get-ProcessRuleMatch $parent $image $cmd $pcmd $user $haloPools $haloFolders
    if ($m) { Add-Finding 'Suspicious process' $m.Severity (Get-ProcessDetail $m $src $parent $image $cmd $user) -EvidenceType $m.Type -Confidence $m.Confidence -RuleId $m.Rule -Extra @{ Time = $time; SourceFile = $src; MatchedIndicators = (($image -split '[\\/]')[-1]) } } }
$addConnection = { param($src, $time, $image, $address, $port)
    if ([string]$address -match '^(127\.|::1$|::ffff:127\.)') { return }   # inside this computer, for example a test tool on port 4444
    $x = @{ Time = $time; SourceFile = $src; MatchedIndicators = "${address}:$port" }
    if ([string]$port -eq $ShellPort) { $sev = Get-PortSeverity $image; Add-Finding 'Outbound connection to the reverse shell port' $sev "$image, connection to ${address}:$port ($src). The port is the default of the tool." -EvidenceType $(if ($sev -eq 'High') { 'PostExploitation' } else { 'SuspiciousActivity' }) -Confidence $(if ($sev -eq 'High') { 'Moderate' } else { 'Low' }) -RuleId 'HALO-NET-001' -Extra $x }
    elseif ($ListedIps.ContainsKey([string]$address)) { Add-Finding 'Connection to a listed address' 'Medium' "$image, connection with ${address}:$port ($src)." -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-NET-002' -Extra $x } }
Invoke-Step '5. Event logs and EDR export' {
    foreach ($r in @($evidence['edr_processes.csv'] | Where-Object { $_ })) { if ($r.timestamp_utc -isnot [datetime] -or $r.timestamp_utc -ge $Since.ToUniversalTime()) { & $addProcess 'edr_processes.csv' $(if ($r.timestamp_utc -is [datetime]) { $r.timestamp_utc }) $r.parent_image $r.image $r.command_line '' $r.user } }
    if (-not $onHost) { foreach ($s in 'Process creation (4688)', 'Security log', 'System log', 'Sysmon', 'PowerShell script blocks (4104)', 'Defender log', 'SQL Server events') { Set-Coverage $s 'Not available' 'this computer is not inspected (-OfflineOnly)' }; return }
    $quick = 'w3wp|wkhtmltoimage|sqlservr|SentItems|\\h-[0-9a-f]{4,}\.exe'
    if ($haloFolders.Count) { $quick += '|' + (Join-Regex $haloFolders) }
    $s = Read-Events 'Security' 4688 { param($e)
        $p = $e.Properties; if ($p.Count -gt 8 -and $p[8].Value) { $script:withCmd++ }
        if ((@($p | ForEach-Object { $_.Value }) -join '|') -match $quick) { $d = Get-EvtData $e; & $addProcess 'Security 4688' $e.TimeCreated $d.ParentProcessName $d.NewProcessName $d.CommandLine '' $d.SubjectUserName } }
    if ($s.State -eq 'No relevant events') { $s.State = 'Not configured'; $s.Detail = 'no process creation events: auditing is probably off' }
    elseif ($s.State -eq 'Successfully inspected' -and -not $script:withCmd) { $s.State = 'Not configured'; $s.Detail = "$($s.Count) event(s) without command lines" }
    Set-Coverage 'Process creation (4688)' $s.State $s.Detail

    $s = Read-Events 'Security' 4697, 4698, 4720, 4732, 1102 { param($e)
        $d = Get-EvtData $e; $x = @{ Time = $e.TimeCreated; SourceFile = "Security $($e.Id)" }
        switch ($e.Id) {
            4697 { $hostChanges.Add([pscustomobject]@{ Time = $e.TimeCreated; What = 'Service'; Detail = "service '$($d.ServiceName)' installed: $($d.ServiceFileName)" }) }
            4698 { $c = [regex]::Match([string]$d.TaskContent, '(?s)<Exec>.*?</Exec>').Value -replace '<[^>]+>', ' '; $hostChanges.Add([pscustomobject]@{ Time = $e.TimeCreated; What = 'Scheduled task'; Detail = "task '$($d.TaskName)' created: $c" }) }
            4720 { $hostChanges.Add([pscustomobject]@{ Time = $e.TimeCreated; What = 'Local account'; Detail = "account '$($d.TargetUserName)' created by '$($d.SubjectUserName)'" }) }
            4732 { if ($d.TargetSid -eq 'S-1-5-32-544') { $hostChanges.Add([pscustomobject]@{ Time = $e.TimeCreated; What = 'Administrator'; Detail = "member $($d.MemberSid) added to Administrators by '$($d.SubjectUserName)'" }) } }
            1102 { Add-Finding 'Event log cleared' 'Medium' 'The Security log was cleared. Earlier events are gone.' -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-HOST-002' -Extra $x }
        } }
    Set-Coverage 'Security log' $s.State $s.Detail

    # Outbound (%%14593) connections that the firewall allowed, to the default port of the tool or to a listed address
    $dest = @("Data[@Name='DestPort']='$ShellPort'") + @($ListedIps.Keys | Sort-Object | ForEach-Object { "Data[@Name='DestAddress']='$_'" }) -join ' or '
    $xp = "*[System[(EventID=5156) and TimeCreated[@SystemTime>='$($Since.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss'.000Z'", [Globalization.CultureInfo]::InvariantCulture))']] and EventData[Data[@Name='Direction']='%%14593'] and EventData[$dest]]"
    $s = Read-Events 'Security' $null { param($e) $d = Get-EvtData $e; & $addConnection "Security 5156" $e.TimeCreated $d.Application $d.DestAddress $d.DestPort } $xp
    if ($s.State -eq 'No relevant events') { $s.State = 'Not configured'; $s.Detail = 'no matching event; auditing of allowed connections is usually off' }
    Set-Coverage 'Allowed connections (5156)' $s.State $s.Detail -Optional

    $s = Read-Events 'System' 7045, 104 { param($e)
        $d = Get-EvtData $e
        if ($e.Id -eq 7045) { $hostChanges.Add([pscustomobject]@{ Time = $e.TimeCreated; What = 'Service'; Detail = "service '$($d.ServiceName)' installed: $($d.ImagePath)" }) }
        else { Add-Finding 'Event log cleared' 'Medium' 'An event log was cleared. Earlier events are gone.' -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-HOST-002' -Extra @{ Time = $e.TimeCreated; SourceFile = 'System 104' } } }
    Set-Coverage 'System log' $s.State $s.Detail

    $s = Read-Events 'Microsoft-Windows-Sysmon/Operational' 1, 3, 11, 23, 26 { param($e)
        if ((@($e.Properties | ForEach-Object { $_.Value }) -join '|') -notmatch "$quick|\|$ShellPort\||$(Join-Regex $ListedIps.Keys)") { return }
        $d = Get-EvtData $e; $x = @{ Time = $e.TimeCreated; SourceFile = "Sysmon $($e.Id)" }
        switch ($e.Id) {
            1 { & $addProcess 'Sysmon 1' $e.TimeCreated $d.ParentImage $d.Image $d.CommandLine $d.ParentCommandLine $d.User }
            3 {
                if ($d.Initiated -eq 'true') { & $addConnection 'Sysmon 3' $e.TimeCreated $d.Image $d.DestinationIp $d.DestinationPort }
            }
            default {   # files that were created or deleted, also when they are gone now
                $n = ([string]$d.TargetFilename -split '\\')[-1]
                if ($d.TargetFilename -match '\\SentItems\\' -and ($r = Get-SentFileRating $n $false)) { $x.MatchedIndicators = $n; Add-Finding 'File in a SentItems folder (event)' $r.Severity "$($d.Image) $(if ($e.Id -eq 11) { 'created' } else { 'deleted' }) $($d.TargetFilename): $($r.Text)." -EvidenceType $(if ($r.Severity -eq 'High') { 'PostExploitation' } else { 'SuspiciousActivity' }) -Confidence $r.Confidence -RuleId $r.Rule -Extra $x }
            }
        } }
    Set-Coverage 'Sysmon' $s.State $s.Detail -Optional

    $s = Read-Events 'Microsoft-Windows-PowerShell/Operational' 4104 { param($e)
        $p = @($e.Properties); $m = Get-ScriptBlockRating ([string]$p[4].Value) ([string]$p[2].Value)
        if ($m) { Add-Finding 'PowerShell script of the tool' $m.Severity "$($m.Text) $($m.Name)." -EvidenceType $m.Type -Confidence $m.Confidence -RuleId 'HALO-PS-001' -Extra @{ Time = $e.TimeCreated; SourceFile = 'PowerShell 4104'; MatchedIndicators = $m.Name } } }
    Set-Coverage 'PowerShell script blocks (4104)' $s.State $s.Detail -Optional

    $s = Read-Events 'Windows PowerShell' 400 { param($e)
        $t = [string]@($e.Properties)[2].Value; if ($t -notmatch 'SentItems') { return }
        & $addProcess 'PowerShell 400' $e.TimeCreated '' 'powershell.exe' (Get-StartedCommand $t) '' '' }
    Set-Coverage 'PowerShell starts (400)' $s.State $s.Detail -Optional

    $s = Read-Events 'Microsoft-Windows-Windows Defender/Operational' 1116, 1117, 5001, 5007 { param($e)
        $d = Get-EvtData $e; $x = @{ Time = $e.TimeCreated; SourceFile = "Defender $($e.Id)" }
        if ($e.Id -in 1116, 1117) {
            $where = "$($d.Path) $($d.'Process Name')"
            $tied = $where -match '\\SentItems\\|w3wp\.exe|wkhtmltoimage' -or @($haloFolders | Where-Object { $where.IndexOf($_, [StringComparison]::OrdinalIgnoreCase) -ge 0 }).Count
            if ($tied) { Add-Finding 'Defender detection in Halo' 'High' "'$($d.'Threat Name')' in $($d.Path), process $($d.'Process Name')." -EvidenceType PostExploitation -Confidence Moderate -RuleId 'HALO-DEF-001' -Extra $x } else { $script:otherDetections++ }
        } elseif ($e.Id -eq 5001) { Add-Finding 'Defender real-time protection off' 'Medium' 'Real-time protection was switched off.' -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-DEF-002' -Extra $x }
        elseif ($d.'New Value' -match '\\Exclusions\\(.+)') { Add-Finding 'Defender exclusion added' 'Medium' "Exclusion: $($Matches[1])" -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-DEF-002' -Extra $x } }
    Set-Coverage 'Defender log' $s.State $s.Detail -Optional
    if ($script:otherDetections) { Add-Finding 'Other Defender detections' 'Info' "$($script:otherDetections) detection(s) outside Halo in the window. Review them in Windows Security." -EvidenceType Context -Confidence Low }

    $s = Read-Events 'Application' 15457 { param($e)
        $v = @($e.Properties | ForEach-Object { [string]$_.Value })
        if ($v -contains 'xp_cmdshell' -and $v[1] -eq '0' -and $v[2] -eq '1') { Add-Finding 'xp_cmdshell switched on' 'Medium' 'SQL Server reports that xp_cmdshell was changed from 0 to 1. Halo advises keeping it off.' -EvidenceType SuspiciousActivity -Confidence Moderate -RuleId 'HALO-SQL-001' -Extra @{ Time = $e.TimeCreated; SourceFile = 'Application 15457' } } }
    Set-Coverage 'SQL Server events' $s.State "$($s.Detail) (only when SQL Server runs on this computer)".Trim() -Optional

    # The exploit corrupts the memory of the renderer. Bad HTML can crash it too, so only the timing gives this weight (step 7)
    $script:crashes = New-Object System.Collections.Generic.List[datetime]
    $s = Read-Events 'Application' 1000 { param($e)
        if (Test-RendererCrash $e) { $script:crashes.Add($e.TimeCreated); $hostChanges.Add([pscustomobject]@{ Time = $e.TimeCreated; What = 'Renderer crash'; Detail = "wkhtmltoimage.exe crashed with code $(@($e.Properties)[6].Value)" }) } }
    Set-Coverage 'Application crashes (1000)' $s.State $s.Detail -Optional
    if ($script:crashes.Count) { $t = @($script:crashes | Sort-Object); Add-Finding 'Renderer crashes' 'Info' "wkhtmltoimage.exe crashed $($t.Count) time(s), $(ConvertTo-UtcText $t[0]) to $(ConvertTo-UtcText $t[-1]). The exploit can cause that, and so can bad HTML. Compare the times with template previews in the web logs." -EvidenceType Context -Confidence Low }
}

# ================================================================= 6. live state
Invoke-Step '6. Running processes and connections' {
    if (-not $onHost) { Set-Coverage 'Running processes' 'Not available' 'this computer is not inspected (-OfflineOnly)'; Set-Coverage 'Network connections' 'Not available' 'this computer is not inspected (-OfflineOnly)'; return }
    $byId = @{}
    try { foreach ($p in Get-CimInstance Win32_Process -Property ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate -ErrorAction Stop) { $byId[[int]$p.ProcessId] = $p }; Set-Coverage 'Running processes' $(if ($isAdmin) { 'Successfully inspected' } else { 'Incomplete' }) "$($byId.Count) process(es)$(if (-not $isAdmin) { ', without the paths and command lines of other users' })" }
    catch { Set-Coverage 'Running processes' 'Read failed' 'Win32_Process' }
    foreach ($p in $byId.Values) {
        $par = $byId[[int]$p.ParentProcessId]; if ($par -and $par.CreationDate -gt $p.CreationDate) { $par = $null }   # the parent ended and its ID was used again
        $img = if ($p.ExecutablePath) { $p.ExecutablePath } else { $p.Name }
        & $addProcess 'running process' $p.CreationDate $(if ($par) { if ($par.ExecutablePath) { $par.ExecutablePath } else { $par.Name } }) $img ([string]$p.CommandLine) $(if ($par) { [string]$par.CommandLine }) ''
        if ($p.Name -eq 'w3wp.exe') {
            foreach ($x in $installs) {
                if (-not @($x.Pools | Where-Object { [string]$p.CommandLine -match ('-ap\s+"?' + [regex]::Escape($_) + '"?(\s|$)') }).Count) { continue }
                $w = @($x.Files | Sort-Object Written)
                if ($w.Count -and $p.CreationDate.ToUniversalTime() -lt $w[-1].Written) { Add-Finding 'Halo worker older than its files' 'Medium' "Process $($p.ProcessId) started $(ConvertTo-UtcText $p.CreationDate), before the files in $($x.Folder) were written ($(ConvertTo-UtcText $w[-1].Written)). It can still run the old version: restart the site and check the About window." -EvidenceType Exposure -Confidence Low -RuleId 'HALO-VER-002' }
            }
        }
    }
    try {
        $conns = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object { $_.State -in 'Established', 'SynSent', 'CloseWait' }); Set-Coverage 'Network connections' 'Successfully inspected' "$($conns.Count) connection(s) at the time of the run"
        foreach ($c in $conns) {
            $o = $byId[[int]$c.OwningProcess]; $n = if ($o) { [string]$o.Name } else { "process $($c.OwningProcess)" }
            & $addConnection 'live connection' $null $n $c.RemoteAddress $c.RemotePort
        }
    } catch { Set-Coverage 'Network connections' 'Read failed' 'Get-NetTCPConnection' }
}

# ================================================================= 7. changes after the first suspect request
Invoke-Step '7. Changes on the host and in Halo' {
    $first = @(@($webFindings | Where-Object { $_.Severity -ne 'Info' -and $_.Type -in 'ExploitationAttempt', 'PostExploitation' } | ForEach-Object { $_.Extra.Time }) + @($Findings | Where-Object { $_.EvidenceType -eq 'PostExploitation' -and $_.TimestampUTC } | ForEach-Object { ConvertTo-EvidenceDate $_.TimestampUTC }) | Where-Object { $_ } | Sort-Object)[0]
    $after = 0; $odd = 0
    foreach ($c in @($hostChanges | Sort-Object { $_.Time.ToUniversalTime() }, What, Detail)) {
        $x = @{ Time = $c.Time; SourceFile = $c.What }
        if ($c.What -in 'Service', 'Scheduled task' -and $c.Detail -match $OddPathRx) { $odd++; $sev = if ($c.Detail -match '\\SentItems\\') { 'High' } else { 'Medium' }; Add-Finding 'Service or task from an unusual place' $sev "$($c.Detail)" -EvidenceType $(if ($sev -eq 'High') { 'PostExploitation' } else { 'SuspiciousActivity' }) -Confidence Moderate -RuleId 'HALO-HOST-001' -Extra $x }
        elseif ($first -and $c.Time.ToUniversalTime() -ge $first.ToUniversalTime()) { if (++$after -le 100) { Add-Finding "$($c.What) $(if ($c.What -ne 'Renderer crash') { 'changed ' })after the first suspect request" 'Medium' "$($c.Detail). The first suspect activity was at $(ConvertTo-UtcText $first). Timing is not proof: patching and response cause changes too." -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-CORR-003' -Extra $x } }
    }
    if ($after -gt 100) { Add-Finding 'Changes after the first suspect request' 'Medium' "$($after - 100) more change(s) not listed." -EvidenceType SuspiciousActivity -Confidence Low -RuleId 'HALO-CORR-003' }
    $rest = $hostChanges.Count - $after - $odd
    if ($rest -gt 0) { Add-Finding 'Other changes in the window' 'Info' "$rest change(s) without a link to a suspect request: $(($hostChanges | Group-Object What | Sort-Object Name | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', ') in total." -EvidenceType Context -Confidence Low }
    if ($first) { Add-Finding 'First suspect activity' 'Info' "$(ConvertTo-UtcText $first). Review accounts, services, tasks and API applications created after it, and every system that Halo has credentials for." -EvidenceType Context -Confidence Low }
}
} else { foreach ($s in 'Halo version', 'SentItems folder', 'Halo database', 'Windows event logs') { Set-Coverage $s 'Not available' 'not checked with -OnlyIisLogs' } }
$finished = $true
}
finally {
# ================================================================= coverage and reports (also after Ctrl+C)
    if (-not $finished) { Set-Coverage 'Run' 'Incomplete' 'the run was interrupted' }
    foreach ($b in $script:BudgetSteps) { if (-not $script:Coverage.Contains("Step: $b")) { Set-Coverage "Step: $b" 'Incomplete' 'stopped part-way, the -MaxMinutes budget ran out' } }
    if ($onHost -and -not $isAdmin) { Set-Coverage 'Elevation' 'Access denied' 'the run was not elevated' }
    if ($wow64Gap) { Set-Coverage '64-bit PowerShell' 'Incomplete' '32-bit PowerShell sees a redirected System32 and registry' }
    # An exclusion takes evidence away, so it can never lead to exit code 0
    if ($script:ExcludedRules.Count) { Set-Coverage 'Excluded rules' 'Incomplete' ((@($script:ExcludedRules.Keys | Sort-Object) | ForEach-Object { $c = $script:ExcludedRules[$_]; "$_ left out: $($c.High) High, $($c.Medium) Medium, $($c.Info) Info" }) -join '; ') }
    if ($script:FindingsTruncated) { Set-Coverage 'Findings' 'Incomplete' "more than $($script:MaxFindings) findings: only High ones were added after that" }
    $age = [int]((Get-Date).ToUniversalTime().Date - (ConvertTo-EvidenceDate $CatalogueAsOf)).TotalDays
    if ($age -gt 14) { Add-Finding 'Indicators out of date' 'Info' "The indicators were last checked on $CatalogueAsOf, $age days ago. Look for a newer release." -EvidenceType Context -Confidence Low }
    Write-Section 'Coverage'
    foreach ($c in @($script:Coverage.Values)) {
        if ($c.Gap) { $gaps.Add("$($c.Source) ($($c.State))") }
        Add-Finding "Coverage: $($c.Source)" 'Info' "$($c.State)$(if ($c.Detail) { ": $($c.Detail)" })" -EvidenceType $(if ($c.Gap) { 'CoverageGap' } else { 'Context' }) -Confidence High
    }
    $run = New-RunInfo $ScriptVersion $runId $ScriptStart (Get-Date) $Since $CatalogueAsOf
    $counts = Get-FindingCounts $Findings
    $partial = $script:BudgetSteps.Count -gt 0 -or $script:FindingsTruncated -or -not $finished -or @($script:Coverage.Keys | Where-Object { $_ -like 'Step: *' }).Count -gt 0
    $summaryArgs = @{ Counts = $counts; Partial = $partial; Excluded = @($script:ExcludedRules.Keys | Sort-Object); Run = $run; Attempts = $attempts; AttemptsOnly = (Test-AttemptsOnly $Findings); OutcomeUnknown = ($attempts -gt 0 -and -not $counts.High); Mode = $mode }
    $summary = Get-RunSummary @summaryArgs -Gaps $gaps -Report $csvPath
    try { Write-Reports $csvPath $Findings $run $summary $gaps ([bool]$Json) ([bool]$JsonLines) }
    catch { $gaps.Add('Report files (write failed)'); $summaryArgs.Partial = $true; $summary = Get-RunSummary @summaryArgs -Gaps $gaps -Report ''; Write-Warning 'The report could not be written in full to -OutDir.' }

    Write-Section 'Summary'
    Write-Host "High $($counts.High), Medium $($counts.Medium), Exposure $($counts.Exposure), coverage gaps $($gaps.Count). Report: $($summary.report)" -ForegroundColor Cyan
    if ($partial) { Write-Host 'PARTIAL RUN: see the coverage rows.' -ForegroundColor Yellow }
    if ($counts.High) { Write-Host "HIGH findings: strong evidence of a possible compromise. This needs a person now, and is not proof on its own.`n  1. Isolate the server from the internet and the internal network.`n  2. Preserve IIS, proxy and Windows logs, the SentItems folders and database backups before changing anything.`n  3. Contact Halo Support, and follow your incident response process.`n  4. Rotate every credential stored in Halo from a clean computer, and review the connected platforms." -ForegroundColor Red }
    elseif ($counts.Medium) { Write-Host "No High finding. $(if ($summary.attemptsOnly) { 'The findings are scans or attempts; their result is unknown.' } else { 'Review the Medium findings.' })" -ForegroundColor Yellow }
    else { Write-Host 'No indicators observed in the inspected evidence. That does not rule out a compromise.' -ForegroundColor Yellow }
    if ($counts.Exposure) { Write-Host 'EXPOSURE: this Halo version is affected, or may be. Take it offline until it is upgraded and checked.' -ForegroundColor Yellow }
    if ($gaps.Count) { Write-Host "Not checked, or not in full: $($gaps -join '; ')." -ForegroundColor Yellow }
}
Write-Output (ConvertTo-SummaryLine $summary)
if ($ExitCode -or $RemediationsExitCode) { exit (Get-ProcessExitCode $summary.exitCode $RemediationsExitCode) }
