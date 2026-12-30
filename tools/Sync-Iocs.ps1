<#
.SYNOPSIS
    Validates data/indicators.json and keeps the generated block in the hunt script and docs/IOCS.md in step with it.
.DESCRIPTION
    Development-time tool. The hunt script stays self-contained: it never reads the catalogue.
    Check mode (default) validates every record, generates the block and the document in memory, and compares them with the
    files. It also checks that every rule ID in the script is in the catalogue and the other way round.
    -Write writes both. The output depends only on the catalogue, so running it again changes nothing.
    Retired records are left out of the script; docs/IOCS.md lists them as retired.
    Exit code 0 = in sync, 1 = any problem. Adapted from Valystrum NemesIIS Hunt (MIT).
#>
[CmdletBinding()]
param([switch]$Write, [string]$Catalogue, [string]$Script, [string]$Document)

$ErrorActionPreference = 'Stop'
if (-not $Catalogue) { $Catalogue = Join-Path $PSScriptRoot '..\data\indicators.json' }
if (-not $Script) { $Script = Join-Path $PSScriptRoot '..\src\Valystrum-Halo2Shell-Hunt.ps1' }
if (-not $Document) { $Document = Join-Path $PSScriptRoot '..\docs\IOCS.md' }
$Need = 'id', 'rule_id', 'type', 'value', 'description', 'cve', 'category', 'basis', 'confidence', 'source_url', 'source_name', 'source_published',
    'first_seen', 'last_verified', 'review_status', 'applicability', 'false_positives'
$Allowed = @{
    type          = 'ipv4', 'user_agent', 'url_path', 'query_marker', 'file_name', 'file_marker', 'network_port', 'db_marker', 'behaviour'
    category      = 'exploitation_source', 'scanner_source', 'tool_fingerprint', 'request_pattern', 'correlation', 'staged_file', 'process_behavior', 'network_behavior', 'host_change', 'database_marker', 'exposure'
    basis         = 'vendor-observed', 'third-party-observed', 'vendor-guidance', 'research-derived', 'behavioural'
    confidence    = 'High', 'Moderate', 'Low'
    review_status = 'Current', 'NeedsReview', 'Disputed', 'Historical', 'Retired'
}
$Octet = '(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)'

function ConvertTo-Day($v) { if ($v -is [datetime]) { $v.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) } else { [string]$v } }   # PowerShell 7 turns date strings into dates
function Test-Day([string]$s) { $d = [datetime]::MinValue; $s -match '^\d{4}-\d{2}-\d{2}\z' -and [datetime]::TryParseExact($s, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture, 'None', [ref]$d) }
function Test-HttpsUrl([string]$s) { $u = $null; [uri]::TryCreate($s, [UriKind]::Absolute, [ref]$u) -and $u.Scheme -eq 'https' -and $u.Host }

function Get-CatalogueProblems($Records) {
    $ids = @{}; $keys = @{}; $n = 0
    foreach ($r in $Records) {
        $n++; $l = "record #$n"
        if ($r -isnot [pscustomobject]) { "$l is not an object"; continue }
        $names = @($r.PSObject.Properties.Name); if ($names -contains 'id') { $l = "$($r.id) (record #$n)" }
        $miss = @($Need | Where-Object { $_ -notin $names }); $extra = @($names | Where-Object { $_ -notin $Need -and $_ -notin 'expires', 'other_sources' })
        if ($extra.Count) { "${l}: unexpected field(s): $($extra -join ', ')" }
        if ($miss.Count) { "${l}: missing field(s): $($miss -join ', ')"; continue }
        foreach ($k in $Need) { $v = ConvertTo-Day $r.$k; if (-not $v.Trim() -or $v -cne $v.Trim() -or $v -notmatch '^[\x20-\x7E]+\z') { "${l}: '$k' must be one line of printable ASCII without spaces around it" } }
        foreach ($k in $Allowed.Keys) { if ($r.$k -notin $Allowed[$k]) { "${l}: unknown $k '$($r.$k)'" } }
        if ($r.id -notmatch '^H2S-\d{4}\z') { "${l}: id must look like H2S-0001" } elseif ($ids[$r.id]) { "${l}: duplicate id" }; $ids[[string]$r.id] = $true
        if ($r.rule_id -notmatch '^HALO-[A-Z]+-\d{3}\z') { "${l}: rule_id must look like HALO-WEB-001" }
        if ($r.cve -notmatch '^CVE-\d{4}-\d{4,}\z') { "${l}: '$($r.cve)' is not a CVE ID" }
        $days = @{}; foreach ($k in 'source_published', 'first_seen', 'last_verified', 'expires') { if ($names -contains $k) { $days[$k] = ConvertTo-Day $r.$k; if (-not (Test-Day $days[$k])) { "${l}: $k is not a YYYY-MM-DD date" } } }
        if ([string]::CompareOrdinal($days.last_verified, $days.first_seen) -lt 0) { "${l}: last_verified is before first_seen" }
        if ($days.expires -and [string]::CompareOrdinal($days.expires, $days.first_seen) -le 0) { "${l}: expires is not after first_seen" }
        foreach ($u in @($r.source_url) + @(if ($names -contains 'other_sources') { $r.other_sources })) { if (-not (Test-HttpsUrl $u)) { "${l}: '$u' is not an https URL" } }
        if ($r.value -match '\[\.\]|hxxp') { "${l}: the value is defanged, store the real one" }
        switch ($r.type) {
            'ipv4' { if ($r.value -notmatch "^$Octet(\.$Octet){3}\z") { "${l}: not an IPv4 address" }; if ($names -notcontains 'expires') { "${l}: an address needs an expires date" } }
            'file_name' { try { [void][regex]::new($r.value) } catch { "${l}: the file name pattern is not a valid regular expression" } }
            'network_port' { if ($r.value -notmatch '^\d{1,5}\z' -or [int]$r.value -gt 65535) { "${l}: not a port number" } }
        }
        $key = "$($r.rule_id)|$($r.type)|$($r.value)".ToLowerInvariant(); if ($keys[$key]) { "${l}: same rule, type and value as $($keys[$key])" } else { $keys[$key] = $r.id }
    }
    # An empty list would make a pattern of the script empty, and an empty pattern matches everything
    foreach ($t in $Allowed.type) { if ($t -ne 'behaviour' -and -not @($Records | Where-Object { $_.type -eq $t -and $_.review_status -ne 'Retired' }).Count) { "no active record of type $t" } }
}
function New-ScriptBlockText($Records) {
    $q = { param($s) "'" + ([string]$s).Replace("'", "''") + "'" }
    $as = @($Records | ForEach-Object { ConvertTo-Day $_.last_verified } | Sort-Object)[-1]
    "`$CatalogueAsOf = '$as'"
    '$IocCatalogue = @('
    # behaviour records are code in the script; here only their rule IDs are checked
    foreach ($r in $Records) { if ($r.review_status -ne 'Retired' -and $r.type -ne 'behaviour') { "    @{ Id = $(& $q $r.id); Rule = $(& $q $r.rule_id); Type = $(& $q $r.type); Value = $(& $q $r.value) }" } }
    ')'
}
function New-Document($Records) {
    $cell = { param($s) ([string]$s).Replace('|', '\|') }
    $titles = [ordered]@{ request_pattern = 'Requests (web logs)'; correlation = 'Correlation'; tool_fingerprint = 'Tool fingerprints'; exploitation_source = 'Addresses: exploitation'; scanner_source = 'Addresses: scanning'
        staged_file = 'Files'; process_behavior = 'Processes'; network_behavior = 'Network'; host_change = 'Changes on the host'; database_marker = 'Halo database (evidence exports)'; exposure = 'Version' }
    '# Indicators and rules'
    ''
    '<!-- Generated from data/indicators.json by tools/Sync-Iocs.ps1 -Write. Do not edit by hand. -->'
    ''
    'Addresses are defanged here. The basis says where a record comes from:'
    ''
    '- **vendor-observed**: Halo saw it in attacks. **third-party-observed**: a security company saw it in an attack.'
    '- **vendor-guidance**: Halo publishes it as something to check for. It describes the public tool, not necessarily an attack.'
    '- **research-derived**: from analysis of the published exploit by others, or from the CVE record.'
    '- **behavioural**: general suspicious behaviour, chosen by this project. Not specific to this campaign.'
    ''
    'Every default name of the tool can be changed by the attacker. No source has published file hashes or domains.'
    'Limitations of each check are in the README; where sources disagree is in [SOURCES.md](SOURCES.md).'
    foreach ($c in $titles.Keys) {
        $rs = @($Records | Where-Object { $_.category -eq $c }); if (-not $rs.Count) { continue }
        ''; "## $($titles[$c])"; ''
        '| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |'; '|---|---|---|---|---|---|---|---|'
        foreach ($r in $rs) {
            $v = if ($r.type -eq 'ipv4') { $r.value -replace '\.(?=\d+$)', '[.]' } else { $r.value }
            $v = if ($r.type -eq 'behaviour') { & $cell ($v.Replace('<', '&lt;')) } else { '`' + (& $cell $v) + '`' }
            $more = @(if ($r.PSObject.Properties['other_sources']) { $k = 1; foreach ($u in $r.other_sources) { $k++; "[$k]($u)" } }) -join ' '
            $exp = if ($r.PSObject.Properties['expires']) { ", expires $(ConvertTo-Day $r.expires)" }; $st = if ($r.review_status -ne 'Current') { ", **$($r.review_status)**" }
            "| $($r.rule_id) | $($r.id) | $v | $(& $cell ($r.description.Replace('<', '&lt;'))) | $($r.basis), $($r.confidence) | $(& $cell $r.false_positives) | [$($r.source_name)]($($r.source_url)) $(ConvertTo-Day $r.source_published) $more | $(ConvertTo-Day $r.last_verified)$exp$st |".Replace('  |', ' |')
        }
    }
}
function Stop-WithProblems($Problems) { foreach ($p in $Problems) { Write-Output "ERROR: $p" }; Write-Output "Sync-Iocs: $(@($Problems).Count) problem(s)."; exit 1 }

try {
    $raw = [IO.File]::ReadAllText($Catalogue)
    if (-not $raw.TrimStart().StartsWith('[')) { throw 'the document must be an array' }
    $records = @((ConvertFrom-Json $raw) | ForEach-Object { $_ })   # parentheses: 5.1 emits the array as one object
} catch { Stop-WithProblems @("cannot read the catalogue: $($_.Exception.Message)") }
$problems = @(Get-CatalogueProblems $records)
if ($problems.Count) { Stop-WithProblems $problems }

$text = [IO.File]::ReadAllText($Script)
$nl = if ($text.Contains("`r`n")) { "`r`n" } else { "`n" }
$m = [regex]::Matches($text, '(?ms)^# BEGIN GENERATED IOC Catalogue\r?\n(.*?)^# END GENERATED IOC Catalogue')
if ($m.Count -ne 1) { Stop-WithProblems @('the script needs exactly one BEGIN/END GENERATED IOC Catalogue pair') }
$g = $m[0].Groups[1]
$new = $text.Substring(0, $g.Index) + ((@(New-ScriptBlockText $records) -join $nl) + $nl) + $text.Substring($g.Index + $g.Length)
$errs = $null; [void][Management.Automation.Language.Parser]::ParseInput($new, [ref]$null, [ref]$errs)
if ($errs.Count) { Stop-WithProblems @("the script does not parse: $($errs[0].Message) (line $($errs[0].Extent.StartLineNumber))") }

# Rule IDs: the ones in the code (outside the generated block and the comments) against the catalogue
$code = $new.Remove($g.Index, (@(New-ScriptBlockText $records) -join $nl).Length)
$inCode = @([regex]::Matches(($code -replace '(?s)<#.*?#>', ''), "'(HALO-[A-Z]+-\d{3})'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
$inCat = @($records | Where-Object { $_.review_status -ne 'Retired' } | ForEach-Object { $_.rule_id } | Sort-Object -Unique)
$problems = @($inCode | Where-Object { $_ -notin $inCat } | ForEach-Object { "rule $_ is in the script but not in the catalogue" }) + @($inCat | Where-Object { $_ -notin $inCode } | ForEach-Object { "rule $_ is in the catalogue but not in the script" })
if ($problems.Count) { Stop-WithProblems $problems }

$doc = (@(New-Document $records) -join "`n") + "`n"
$oldDoc = if (Test-Path -LiteralPath $Document) { [IO.File]::ReadAllText($Document).Replace("`r`n", "`n") } else { '' }
$noBom = New-Object Text.UTF8Encoding($false)
if ($Write) {
    if ($new -cne $text) { [IO.File]::WriteAllText($Script, $new, $noBom) }
    if ($doc -cne $oldDoc) { [IO.File]::WriteAllText($Document, $doc, $noBom) }
} else {
    $problems = @(if ($new -cne $text) { 'the generated block in the script differs from the catalogue' }) + @(if ($doc -cne $oldDoc) { 'docs/IOCS.md differs from the catalogue' })
    if ($problems.Count) { Stop-WithProblems ($problems + 'run tools/Sync-Iocs.ps1 -Write') }
}
Write-Output "Sync-Iocs: in sync ($($records.Count) records, $($inCat.Count) rules)."
exit 0
