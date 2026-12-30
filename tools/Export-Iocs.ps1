<#
.SYNOPSIS
    Exports the active indicators of data/indicators.json: Microsoft Defender for Endpoint custom indicators (addresses, Audit
    only), a STIX 2.1 bundle, a CSV for a SIEM, and a plain address list.
.DESCRIPTION
    Defender: addresses only, action Audit (an alert). There is no option to block: addresses change hands, and Halo asks to
    treat a match as a lead. At most 500 rows per file, the import limit of the portal.
    STIX 2.1: addresses, User-Agents and file names. IDs are name-based (UUIDv5), so exporting again updates the same objects.
    Siem: every active record with a literal value or pattern, with its rule, confidence and false positives. URL paths and
    ports in it are normal traffic on their own: use them for correlation, not as alerts.
    Text: the addresses, one per line.

    Records that are retired, historical or expired are left out. -Historical exports ONLY those, for looking back at old
    logs, in files with "Historical" in the name; it never writes the Defender file.

    Reads the catalogue and writes files in -OutDir. No network connection. Adapted from Valystrum NemesIIS Hunt (MIT).
.EXAMPLE
    .\tools\Export-Iocs.ps1 -OutDir C:\IR\iocs
.EXAMPLE
    .\tools\Export-Iocs.ps1 -OutDir C:\IR\iocs -Format Siem -Historical
#>
[CmdletBinding()]
param(
    [string]$Catalogue,
    [string]$OutDir = (Get-Location -PSProvider FileSystem).ProviderPath,
    [ValidateSet('Defender', 'Stix', 'Siem', 'Text')][string[]]$Format = @('Defender', 'Stix', 'Siem', 'Text'),
    [switch]$Historical,
    # Records whose expires date is on or before this day count as expired (default: today)
    [datetime]$AsOf = [datetime]::UtcNow.Date
)

$ErrorActionPreference = 'Stop'
if (-not $Catalogue) { $Catalogue = Join-Path $PSScriptRoot '..\data\indicators.json' }
$Inv = [Globalization.CultureInfo]::InvariantCulture
$Namespace = '6b0c3c5e-2f0b-4c0e-9d53-0f5a8e6f7c21'   # UUIDv5 namespace of this project: never change it, or every STIX ID changes
$Name = if ($Historical) { 'Halo2Shell-Historical' } else { 'Halo2Shell' }

function ConvertTo-Day($Value) { if ($Value -is [datetime]) { $Value.ToString('yyyy-MM-dd', $Inv) } else { [string]$Value } }   # PowerShell 7 turns date strings into dates
function Get-Expiry($Record) { if ($Record.PSObject.Properties['expires']) { ConvertTo-Day $Record.expires } else { '' } }
# RFC 4122 version 5 (SHA-1, name-based) UUID
function New-NameUuid([string]$Namespace, [string]$Name) {
    $ns = ([guid]$Namespace).ToByteArray()
    [Array]::Reverse($ns, 0, 4); [Array]::Reverse($ns, 4, 2); [Array]::Reverse($ns, 6, 2)   # .NET keeps the first three fields little-endian
    $sha = [Security.Cryptography.SHA1]::Create()
    $h = $sha.ComputeHash([byte[]]($ns + [Text.Encoding]::UTF8.GetBytes($Name))); $sha.Dispose()
    $h[6] = ($h[6] -band 0x0F) -bor 0x50; $h[8] = ($h[8] -band 0x3F) -bor 0x80
    $hex = -join ($h[0..15] | ForEach-Object { $_.ToString('x2') })
    '{0}-{1}-{2}-{3}-{4}' -f $hex.Substring(0, 8), $hex.Substring(8, 4), $hex.Substring(12, 4), $hex.Substring(16, 4), $hex.Substring(20, 12)
}
function ConvertTo-CsvLines($Rows) { @($Rows | ConvertTo-Csv | Where-Object { $_ -notlike '#TYPE *' }) }

$day = $AsOf.ToString('yyyy-MM-dd', $Inv)
$records = @((ConvertFrom-Json ([IO.File]::ReadAllText($Catalogue))) | ForEach-Object { $_ } | Where-Object {
        $exp = Get-Expiry $_
        $old = $_.review_status -in 'Retired', 'Historical' -or ($exp -and [string]::CompareOrdinal($exp, $day) -le 0)
        $_.type -ne 'behaviour' -and $old -eq [bool]$Historical
    })
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$OutDir = (Resolve-Path -LiteralPath $OutDir).ProviderPath
$utf8 = New-Object Text.UTF8Encoding($false)
$written = New-Object System.Collections.Generic.List[string]
$ips = @($records | Where-Object { $_.type -eq 'ipv4' })

if ($Format -contains 'Defender' -and -not $Historical) {
    $severity = @{ High = 'High'; Moderate = 'Medium'; Low = 'Low' }
    $rows = @($ips | ForEach-Object {
            [pscustomobject][ordered]@{
                indicatorType = 'IpAddress'; indicatorValue = $_.value; action = 'Audit'; title = "Halo2Shell ($($_.cve)): $($_.category -replace '_', ' ')"
                description = "$($_.description). Source: $($_.source_name) $($_.source_url). Confidence: $($_.confidence). Catalogue id: $($_.id)."
                expirationTime = $(if (Get-Expiry $_) { "$(Get-Expiry $_)T00:00:00.0Z" } else { '' }); severity = $severity[[string]$_.confidence]
                recommendedActions = 'Check the server with Valystrum Halo2Shell Hunt: https://github.com/valystrum/Valystrum-Halo2Shell-Hunt'
                rbacGroups = ''; category = ''; mitretechniques = ''; GenerateAlert = 'True'
            } })
    for ($i = 0; $i -lt $rows.Count; $i += 500) {
        $path = Join-Path $OutDir ('{0}-Defender-IpAddress-{1:d3}.csv' -f $Name, ($i / 500 + 1))
        [IO.File]::WriteAllLines($path, [string[]](ConvertTo-CsvLines $rows[$i..([Math]::Min($i + 499, $rows.Count - 1))]), $utf8); $written.Add($path)
    }
}
if ($Format -contains 'Stix') {
    $patterns = @{ ipv4 = "[ipv4-addr:value = '{0}']"; user_agent = "[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' LIKE '%{0}%']"; file_name = "[file:name MATCHES '^{0}$']" }
    $score = @{ High = 85; Moderate = 50; Low = 15 }   # STIX 2.1 Appendix A, None/Low/Med/High scale
    $identity = [ordered]@{ type = 'identity'; spec_version = '2.1'; id = 'identity--' + (New-NameUuid $Namespace 'identity:valystrum-halo2shell-hunt')
        created = '2026-12-29T00:00:00.000Z'; modified = '2026-12-29T00:00:00.000Z'; name = 'Valystrum Halo2Shell Hunt indicator catalogue' }
    $objects = @($identity) + @($records | Where-Object { $patterns.ContainsKey([string]$_.type) } | ForEach-Object {
            $first = ConvertTo-Day $_.first_seen
            $o = [ordered]@{
                type = 'indicator'; spec_version = '2.1'; id = 'indicator--' + (New-NameUuid $Namespace "indicator:$($_.type):$($_.value)")
                created_by_ref = $identity.id; created = "${first}T00:00:00.000Z"; modified = "$(ConvertTo-Day $_.last_verified)T00:00:00.000Z"; name = [string]$_.description
                description = "$($_.description). False positives: $($_.false_positives) Source: $($_.source_name). Catalogue id: $($_.id)."
                indicator_types = @('malicious-activity'); pattern = $patterns[[string]$_.type].Replace('{0}', ([string]$_.value).Replace('\', '\\').Replace("'", "\'"))
                pattern_type = 'stix'; pattern_version = '2.1'; valid_from = "${first}T00:00:00.000Z"
            }
            if (Get-Expiry $_) { $o.valid_until = "$(Get-Expiry $_)T00:00:00.000Z" }
            $o.confidence = $score[[string]$_.confidence]; $o.labels = @([string]$_.category) + @(if ($Historical) { 'historical' })
            $o.external_references = @([ordered]@{ source_name = 'cve'; external_id = [string]$_.cve }, [ordered]@{ source_name = [string]$_.source_name; url = [string]$_.source_url })
            $o
        })
    $bundle = [ordered]@{ type = 'bundle'; id = 'bundle--' + (New-NameUuid $Namespace ('bundle:' + (($objects | ForEach-Object { $_.id + '@' + $_.modified }) -join ','))); objects = $objects }
    $path = Join-Path $OutDir "$Name-STIX21.json"; [IO.File]::WriteAllText($path, (ConvertTo-Json -InputObject $bundle -Depth 6), $utf8); $written.Add($path)
}
if ($Format -contains 'Siem') {
    $rows = @($records | ForEach-Object {
            [pscustomobject][ordered]@{ id = $_.id; rule_id = $_.rule_id; type = $_.type; value = $_.value; confidence = $_.confidence; basis = $_.basis; review_status = $_.review_status; cve = $_.cve
                description = $_.description; false_positives = $_.false_positives; first_seen = (ConvertTo-Day $_.first_seen); last_verified = (ConvertTo-Day $_.last_verified); expires = (Get-Expiry $_); source_url = $_.source_url } })
    if ($rows.Count) { $path = Join-Path $OutDir "$Name-SIEM.csv"; [IO.File]::WriteAllLines($path, [string[]](ConvertTo-CsvLines $rows), $utf8); $written.Add($path) }
}
if ($Format -contains 'Text') { $path = Join-Path $OutDir "$Name-IPv4.txt"; [IO.File]::WriteAllLines($path, [string[]]@($ips | ForEach-Object { [string]$_.value } | Sort-Object -Unique), $utf8); $written.Add($path) }

if ($Historical) { Write-Warning 'Historical mode: these records are retired, historical or expired. Use them to look back at old logs, not for alerts.' }
Write-Output "Export-Iocs: $($records.Count) $(if ($Historical) { 'historical' } else { 'active' }) record(s), $($ips.Count) address(es), as of $day, $($written.Count) file(s) in $OutDir"
