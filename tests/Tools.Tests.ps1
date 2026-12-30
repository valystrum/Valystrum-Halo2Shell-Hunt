#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# Copyright (c) 2026 Valystrum and contributors. Licensed under the MIT License.
# Tests for tools/. Every write goes to TestDrive: the real catalogue, script and documents are only read.

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot; $script:Tools = Join-Path $Root 'tools'; $script:Exe = (Get-Process -Id $PID).Path
    # Continue: GitHub Actions sets Stop, and 5.1 then turns the expected stderr text of a tool into an exception
    function Invoke-Tool([string]$Name, [string[]]$More) { $ErrorActionPreference = 'Continue'; $o = & $Exe -NoProfile -ExecutionPolicy Bypass -File "$Tools\$Name" @More; [pscustomobject]@{ Code = $LASTEXITCODE; Out = ($o -join "`n") } }
    function Get-Records { $raw = [IO.File]::ReadAllText("$Root\data\indicators.json"); @((ConvertFrom-Json $raw) | ForEach-Object { $_ }) }
    # A copy of the catalogue with a change; dates stay text on both PowerShell versions
    function New-Catalogue([string]$Name, [scriptblock]$Change) {
        $r = [System.Collections.ArrayList]@(Get-Records)
        foreach ($x in $r) { foreach ($k in 'source_published', 'first_seen', 'last_verified', 'expires') { if ($x.PSObject.Properties[$k] -and $x.$k -is [datetime]) { $x.$k = $x.$k.ToString('yyyy-MM-dd') } } }
        & $Change $r; $p = "$TestDrive\$Name.json"; [IO.File]::WriteAllText($p, (ConvertTo-Json -InputObject @($r) -Depth 4)); $p
    }
    function New-Report([string]$Name, [string]$HostName, [string]$Severity, [string]$Type, [string]$Version, $Summary) {
        [void](New-Item -ItemType Directory "$TestDrive\fleet" -Force)
        $row = [pscustomobject][ordered]@{ Severity = $Severity; Check = 'c'; Detail = '=1+1'; Host = $HostName; EvidenceType = $Type; ToolVersion = $Version; RunStartUTC = '2026-12-29T10:00:00Z'; CatalogueAsOf = '2026-12-29' }
        [IO.File]::WriteAllLines("$TestDrive\fleet\$Name.csv", [string[]]@($row | ConvertTo-Csv | Where-Object { $_ -notlike '#TYPE*' }))
        if ($Summary) { $Summary.RecordType = 'Summary'; [IO.File]::WriteAllText("$TestDrive\fleet\$Name.jsonl", (ConvertTo-Json $Summary -Compress) + "`n") }
    }
}

Describe 'Sync-Iocs' {
    It 'finds the repository in sync' { $r = Invoke-Tool 'Sync-Iocs.ps1'; $r.Code | Should -Be 0 -Because $r.Out }
    It 'writes the same bytes again, and repairs a block that was edited by hand' {
        $s = "$TestDrive\s.ps1"; $d = "$TestDrive\d.md"; $orig = [IO.File]::ReadAllText("$Root\src\Valystrum-Halo2Shell-Hunt.ps1")
        [IO.File]::WriteAllText($s, $orig.Replace("Value = '4444'", "Value = '5555'")); (Invoke-Tool 'Sync-Iocs.ps1' '-Script', $s, '-Document', $d).Code | Should -Be 1
        (Invoke-Tool 'Sync-Iocs.ps1' '-Write', '-Script', $s, '-Document', $d).Code | Should -Be 0; [IO.File]::ReadAllText($s) | Should -BeExactly $orig
        $h = (Get-FileHash $d).Hash; (Invoke-Tool 'Sync-Iocs.ps1' '-Write', '-Script', $s, '-Document', $d).Code | Should -Be 0; (Get-FileHash $d).Hash | Should -Be $h
    }
    It 'rejects a catalogue with problems and names each of them' {
        $c = New-Catalogue 'bad' { param($r) $r[0].value = '999.1.1.1'; $r[1].id = 'H2S-0001'; $r[2].PSObject.Properties.Remove('expires'); $r[3].last_verified = '2026-01-01'; $r[4].source_url = 'http://x.example'; $r[5].PSObject.Properties.Remove('confidence'); $r[6].basis = 'rumour'; $r[7].rule_id = 'HALO-WEB-099' }
        $r = Invoke-Tool 'Sync-Iocs.ps1' '-Catalogue', $c; $r.Code | Should -Be 1
        foreach ($m in 'not an IPv4 address', 'duplicate id', 'needs an expires date', 'last_verified is before', 'not an https URL', 'missing field\(s\): confidence', "unknown basis 'rumour'") { $r.Out | Should -Match $m }
    }
    It 'rejects a rule that the script does not have, and a retired record leaves the script' {
        $c = New-Catalogue 'rule' { param($r) $r[15].rule_id = 'HALO-CORR-099' }; (Invoke-Tool 'Sync-Iocs.ps1' '-Catalogue', $c).Out | Should -Match 'rule HALO-CORR-099 is in the catalogue but not in the script'
        $c = New-Catalogue 'ret' { param($r) $r[0].review_status = 'Retired' }; $s = "$TestDrive\s2.ps1"; Copy-Item "$Root\src\Valystrum-Halo2Shell-Hunt.ps1" $s
        (Invoke-Tool 'Sync-Iocs.ps1' '-Write', '-Catalogue', $c, '-Script', $s, '-Document', "$TestDrive\d2.md").Code | Should -Be 0; [IO.File]::ReadAllText($s) | Should -Not -Match '213\.218\.161\.200'; [IO.File]::ReadAllText("$TestDrive\d2.md") | Should -Match '\*\*Retired\*\*'
    }
}

Describe 'Test-IocFreshness' {
    It 'is quiet on the day of the check, and calls records stale, expired or unverified later' {
        $asOf = @(Get-Records | ForEach-Object { if ($_.last_verified -is [datetime]) { $_.last_verified.ToString('yyyy-MM-dd') } else { $_.last_verified } } | Sort-Object)[0]
        $r = Invoke-Tool 'Test-IocFreshness.ps1' '-Now', $asOf, '-Strict'; $r.Code | Should -Be 0 -Because $r.Out
        $r = Invoke-Tool 'Test-IocFreshness.ps1' '-Now', '2027-06-01', '-Strict'; $r.Code | Should -Be 1; $r.Out | Should -Match 'expired'; $r.Out | Should -Match 'stale'
        $c = New-Catalogue 'unv' { param($r) $r[10].review_status = 'NeedsReview'; $r[11].review_status = 'Retired'; $r[11].last_verified = '2026-12-28' }; (Invoke-Tool 'Test-IocFreshness.ps1' '-Catalogue', $c, '-Now', $asOf).Out | Should -Match 'unverified'
    }
}

Describe 'Export-Iocs' {
    BeforeAll {
        $script:Cat = New-Catalogue 'exp' { param($r) $r[0].review_status = 'Retired'; $r[1].expires = '2026-12-30'; $r[4].review_status = 'Historical' }
        $script:R1 = Invoke-Tool 'Export-Iocs.ps1' '-Catalogue', $Cat, '-OutDir', "$TestDrive\e1", '-AsOf', '2026-12-31'
        $script:R2 = Invoke-Tool 'Export-Iocs.ps1' '-Catalogue', $Cat, '-OutDir', "$TestDrive\e2", '-AsOf', '2026-12-31', '-Historical'
    }
    It 'leaves out retired, historical and expired records' {
        $R1.Code | Should -Be 0; $all = (Get-ChildItem "$TestDrive\e1" | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join ' '
        $all | Should -Match '69\.8\.133\.250'; $all | Should -Not -Match '213\.218\.161\.200|95\.139\.171\.96'; (Import-Csv "$TestDrive\e1\Halo2Shell-SIEM.csv").id | Should -Not -Contain 'H2S-0005'
    }
    It 'only ever asks Defender for an audit, for addresses' { $d = @(Import-Csv "$TestDrive\e1\Halo2Shell-Defender-IpAddress-001.csv"); $d.Count | Should -Be 2; @($d.action | Select-Object -Unique) | Should -Be 'Audit'; [IO.File]::ReadAllText("$Tools\Export-Iocs.ps1") | Should -Not -Match "'Block" }
    It 'writes a STIX 2.1 bundle with stable IDs' {
        [void](Invoke-Tool 'Export-Iocs.ps1' '-Catalogue', $Cat, '-OutDir', "$TestDrive\e3", '-AsOf', '2026-12-31', '-Format', 'Stix')
        $a = [IO.File]::ReadAllText("$TestDrive\e1\Halo2Shell-STIX21.json"); $a | Should -BeExactly ([IO.File]::ReadAllText("$TestDrive\e3\Halo2Shell-STIX21.json"))
        $o = @(($a | ConvertFrom-Json).objects); $o[0].type | Should -Be 'identity'; @($o.id | Where-Object { $_ -notmatch '^(identity|indicator)--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' }) | Should -BeNullOrEmpty
        @($o.pattern) | Should -Contain "[file:name MATCHES '^h-[0-9a-f]{4,}\\.exe$']"
    }
    It 'exports old records only with -Historical, in files that say so, never for Defender' {
        $f = @(Get-ChildItem "$TestDrive\e2").Name; @($f | Where-Object { $_ -notlike 'Halo2Shell-Historical-*' }) | Should -BeNullOrEmpty; "$f" | Should -Not -Match 'Defender'
        [IO.File]::ReadAllLines("$TestDrive\e2\Halo2Shell-Historical-IPv4.txt") | Should -Be '213.218.161.200', '95.139.171.96'
    }
}

Describe 'Merge-HuntReports' {
    It 'merges reports with and without a summary, and marks old copies' {
        New-Report 'Valystrum-Halo2Shell-Hunt_A_20261229-100000' 'A' 'High' 'PostExploitation' '1.0.0' @{ verdict = 'High'; exitCode = 2; gaps = 3; partial = $false; attempts = 1; attemptsOnly = $false; outcomeUnknown = $false; mode = 'host' }
        New-Report 'Valystrum-Halo2Shell-Hunt_B_20261229-100000' 'B' 'High' 'Exposure' '1.0.0-rc.1' $null; New-Report 'Valystrum-Halo2Shell-Hunt_C_20261229-100000' 'C' 'Info' 'Context' '1.0.0' $null
        $r = Invoke-Tool 'Merge-HuntReports.ps1' '-Path', "$TestDrive\fleet", '-OutDir', "$TestDrive\merged"; $r.Code | Should -Be 0 -Because $r.Out
        $h = @(Import-Csv "$TestDrive\merged\Halo2Shell-Fleet-Hosts.csv"); $h.Host | Should -Be 'A', 'B', 'C'; $h.Verdict | Should -Be 'High', 'Exposure', 'Unknown (no .jsonl)'; $h.OldCopy | Should -Be 'No', 'Yes', 'No'; $h[0].Gaps | Should -Be '3'
        $f = @(Import-Csv "$TestDrive\merged\Halo2Shell-Fleet-Findings.csv"); $f.Count | Should -Be 3; $f[0].Detail | Should -Be "'=1+1"
    }
}

Describe 'Invoke-NableHunt' {
    It 'passes parameters on and moves exit code <C> to <X>' -ForEach @(@{ C = 0; X = 0 }, @{ C = 2; X = 1002 }, @{ C = 3; X = 1003 }) {
        $f = "$TestDrive\fake$C.ps1"; "param([switch]`$ExitCode,[switch]`$SummaryOnly,[switch]`$JsonLines,`$OutDir,`$MaxMinutes,`$HaloReportsPath) `"path=`$HaloReportsPath`"; exit $C" | Set-Content $f
        $r = Invoke-Tool 'Invoke-NableHunt.ps1' '-HuntScript', $f, '-OutDir', "$TestDrive\n", '-HaloReportsPath', 'D:\Halo Data\Reports'; $r.Code | Should -Be $X; $r.Out | Should -Match 'path=D:\\Halo Data\\Reports'
    }
    It 'says when the hunt script is not there' { (Invoke-Tool 'Invoke-NableHunt.ps1' '-HuntScript', "$TestDrive\none.ps1").Code | Should -Be 1010 }
}

Describe 'New-ReleaseNotes' {
    It 'takes the section of the version, and stops without one' {
        "# Changelog`n`n## [Unreleased]`n`n## [1.0.0-rc.1] - 2026-12-30`n`n### Added`n`n- one`n`n## [0.9.0]`n`n- old`n" | Set-Content "$TestDrive\c.md"
        $r = Invoke-Tool 'New-ReleaseNotes.ps1' '-Version', '1.0.0-rc.1', '-TestCount', '7', '-Changelog', "$TestDrive\c.md"; $r.Out | Should -Match '## Added'; $r.Out | Should -Match '7 tests'; $r.Out | Should -Not -Match 'old'
        (Invoke-Tool 'New-ReleaseNotes.ps1' '-Version', '9.9.9', '-TestCount', '7', '-Changelog', "$TestDrive\c.md" 2>$null).Code | Should -Not -Be 0
    }
}
