<#
.SYNOPSIS
    Lists catalogue records that are expired, past the review interval of their category, or not verified.
.DESCRIPTION
    Development-time tool, no network access, changes nothing. Being due means "check the source again", not "remove".
    Retired and Historical records are left alone.
    With -Strict the exit code is 1 when anything is due; the release workflow uses that.
.EXAMPLE
    .\tools\Test-IocFreshness.ps1 -Strict
#>
[CmdletBinding()]
param([string]$Catalogue, [datetime]$Now = [datetime]::UtcNow, [switch]$Strict)

$ErrorActionPreference = 'Stop'
if (-not $Catalogue) { $Catalogue = Join-Path $PSScriptRoot '..\data\indicators.json' }
# Days. The incident is still moving, so addresses and vendor guidance are checked often.
$intervals = @{ exploitation_source = 3; scanner_source = 3 }
$default = 14
$inv = [Globalization.CultureInfo]::InvariantCulture
# PowerShell 7 turns date strings into dates, Windows PowerShell 5.1 does not
function ConvertTo-Day($v) { if ($v -is [datetime]) { $v.Date } else { [datetime]::ParseExact([string]$v, 'yyyy-MM-dd', $inv) } }

$due = @(foreach ($r in @((ConvertFrom-Json ([IO.File]::ReadAllText($Catalogue))) | ForEach-Object { $_ })) {
        if ($r.review_status -in 'Retired', 'Historical') { continue }
        $limit = if ($intervals.ContainsKey([string]$r.category)) { $intervals[[string]$r.category] } else { $default }
        $age = [int][Math]::Floor(($Now.Date - (ConvertTo-Day $r.last_verified)).TotalDays)
        $why = if ($r.PSObject.Properties['expires'] -and (ConvertTo-Day $r.expires) -le $Now.Date) { 'expired' } elseif ($r.review_status -ne 'Current') { 'unverified' } elseif ($age -gt $limit) { 'stale' }
        if ($why) { [pscustomobject]@{ Id = $r.id; Rule = $r.rule_id; Reason = $why; AgeDays = $age; Value = $r.value; Source = $r.source_url } }
    })
$due
Write-Host "Test-IocFreshness: $($due.Count) record(s) due for review on $($Now.ToString('yyyy-MM-dd', $inv))."
if ($Strict) { exit [int]($due.Count -gt 0) }
