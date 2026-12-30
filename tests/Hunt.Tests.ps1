#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }
# Copyright (c) 2026 Valystrum and contributors. Licensed under the MIT License.
# Tests for the hunt script. Synthetic data only: nothing here ran on a real Halo server, and nothing sends a request.
# The unit tests load the functions of the script. The end-to-end tests run it as a child process, in -OfflineOnly mode
# or with -OnlyIisLogs -LogPath, so the computer that runs the tests is not inspected.

BeforeDiscovery {
    $script:VersionCases = @(
        @{ V = '2.250.114'; C = ''; S = 'Affected' }, @{ V = '2.250.115'; C = 'stable'; S = 'Fixed' }, @{ V = '2.250.115.0'; C = ''; S = 'Fixed' }, @{ V = 'v2.250.120'; C = ''; S = 'Fixed' }
        @{ V = '2.250.120'; C = 'beta'; S = 'Unknown' }, @{ V = '2.251.0'; C = ''; S = 'Affected' }, @{ V = '2.264.8'; C = 'beta'; S = 'Affected' }, @{ V = '2.264.9'; C = 'beta'; S = 'Fixed' }
        @{ V = '2.266.1'; C = ''; S = 'Fixed' }, @{ V = '1.9.9'; C = ''; S = 'Unknown' }, @{ V = '3.0.0'; C = ''; S = 'Unknown' }, @{ V = '2.250'; C = ''; S = 'Unknown' }, @{ V = 'latest'; C = ''; S = 'Unknown' }, @{ V = ''; C = 'stable'; S = 'Unknown' })
    $script:ProcessCases = @(
        @{ N = 'renderer starts cmd'; P = 'C:\Halo\WebApp\api\wkhtmltoimage.exe'; I = 'C:\Windows\System32\cmd.exe'; C = 'cmd /c x'; R = 'HALO-PROC-002'; S = 'High' }
        @{ N = 'staged script'; P = 'C:\Windows\System32\cmd.exe'; I = 'C:\Windows\System32\powershell.exe'; C = 'powershell -File C:\x\Attachments\SENT\12\r-0a1b2c.ps1'; R = 'HALO-PROC-001'; S = 'High' }
        @{ N = 'staged script without -File'; P = 'C:\Windows\System32\cmd.exe'; I = 'C:\Windows\System32\wscript.exe'; C = 'wscript.exe "C:\My Data\Attachments\SENT\12\w-0a1b2c.js"'; R = 'HALO-PROC-001'; S = 'High' }
        @{ N = 'program in the folder'; P = 'C:\Windows\explorer.exe'; I = 'C:\x\Attachments\SENT\12\tool.exe'; C = 'tool'; R = 'HALO-PROC-001'; S = 'High' }
        @{ N = 'investigator opens a file'; P = 'C:\Windows\explorer.exe'; I = 'C:\Windows\notepad.exe'; C = 'notepad.exe C:\x\Attachments\SENT\12\r-0a1b2c.ps1'; R = 'HALO-PROC-001'; S = 'Medium' }
        @{ N = 'investigator names a file in PowerShell'; P = 'C:\Windows\explorer.exe'; I = 'C:\Windows\System32\powershell.exe'; C = 'powershell -Command Get-FileHash C:\x\Attachments\SENT\12\r-0a1b2c.ps1'; R = 'HALO-PROC-001'; S = 'Medium' }
        @{ N = 'renderer starts a shell that names a file'; P = 'C:\Halo\WebApp\api\wkhtmltoimage.exe'; I = 'C:\Windows\System32\cmd.exe'; C = 'cmd /c type C:\x\Attachments\SENT\12\r-0a1b2c.ps1'; R = 'HALO-PROC-002'; S = 'High' }
        @{ N = 'shell helper'; P = 'C:\Windows\explorer.exe'; I = 'C:\Users\Public\h-0a1b2c3d.exe'; C = 'h-0a1b2c3d.exe --reverse'; R = 'HALO-PROC-004'; S = 'High' }
        @{ N = 'child of the shell helper'; P = 'C:\x\h-0a1b2c3d.exe'; I = 'C:\Windows\System32\whoami.exe'; C = 'whoami'; R = 'HALO-PROC-004'; S = 'High' }
        @{ N = 'worker of the Halo pool starts a shell'; P = 'C:\Windows\System32\inetsrv\w3wp.exe'; I = 'C:\Windows\System32\cmd.exe'; C = 'cmd /c dir'; U = 'IIS APPPOOL\HaloPool'; R = 'HALO-PROC-003'; S = 'High' }
        @{ N = 'worker of another pool starts a shell'; P = 'C:\Windows\System32\inetsrv\w3wp.exe'; I = 'C:\Windows\System32\cmd.exe'; C = 'cmd /c dir'; U = 'IIS APPPOOL\Other'; R = 'HALO-PROC-003'; S = 'Medium' }
        @{ N = 'database engine starts a shell'; P = 'C:\Program Files\Microsoft SQL Server\sqlservr.exe'; I = 'C:\Windows\System32\cmd.exe'; C = 'cmd /c dir'; R = 'HALO-PROC-005'; S = 'Medium' }
        @{ N = 'renderer starts conhost'; P = 'C:\Halo\WebApp\api\wkhtmltoimage.exe'; I = 'C:\Windows\System32\conhost.exe'; C = 'conhost 0x4'; R = $null }
        @{ N = 'Halo worker starts the renderer'; P = 'C:\Windows\System32\inetsrv\w3wp.exe'; I = 'C:\Halo\WebApp\api\wkhtmltoimage.exe'; C = 'wkhtmltoimage a b'; U = 'IIS APPPOOL\HaloPool'; R = $null }
        @{ N = 'administrator starts PowerShell'; P = 'C:\Windows\explorer.exe'; I = 'C:\Windows\System32\powershell.exe'; C = 'powershell'; R = $null })
}

BeforeAll {
    $script:ScriptPath = Join-Path $PSScriptRoot '..\src\Valystrum-Halo2Shell-Hunt.ps1'
    $script:Fix = Join-Path $PSScriptRoot 'fixtures'
    $script:Source = [IO.File]::ReadAllText($script:ScriptPath)
    $script:Ast = [Management.Automation.Language.Parser]::ParseInput($script:Source, [ref]$null, [ref]$null)
    $Since = [datetime]'2026-11-01'; $ToolName = 'Valystrum Halo2Shell Hunt'
    $a = $script:Source.IndexOf('# BEGIN FUNCTIONS'); $b = $script:Source.IndexOf('# END FUNCTIONS')
    . ([scriptblock]::Create($script:Source.Substring($a, $b - $a)))
    function Write-Host { }   # findings are checked as objects

    $script:Header = '#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status'
    function New-Log([string]$Name, [string[]]$Lines) { $p = Join-Path $TestDrive $Name; [void](New-Item -ItemType Directory -Path (Split-Path $p) -Force); [IO.File]::WriteAllText($p, ($Lines -join "`r`n") + "`r`n"); Get-Item -LiteralPath $p }
    function Read-Logs($Files, [datetime]$From = $Since) { $script:LogIssues.Clear(); $script:LogStats.Clear(); $script:LogDuplicates = 0; @(Read-WebLogs $Files $From) }
    function Get-Rules($Records) { @(Get-WebFindings $Records 15 | ForEach-Object { "$($_.Rule) $($_.Severity)" }) }
    function New-Rec([string]$Kind, [string]$Time, [string]$Status = '201', [string]$Ua = 'python-requests/2.31.0', [bool]$UaLogged = $true) {
        $m, $p = @{ Ticket = 'POST', '/api/Tickets'; Vote = 'POST', '/api/kbarticle/vote'; Store = 'POST', '/api/EmailStore'; Preview = 'POST', '/api/EmailTemplate/preview'; File = 'GET', '/Attachments/SentItems/1/t-0a1b2c3d.rxt'; Admin = 'GET', '/api/SetupTabGroup' }[$Kind]
        New-LogRecord ([datetime]::Parse("2026-12-28T${Time}Z", [Globalization.CultureInfo]::InvariantCulture, 'AdjustToUniversal')) '203.0.113.50' '' $m $p '' $Status $Ua $UaLogged 'u_ex.log' 1
    }
    function Get-TreeState([string]$Path) { @(Get-ChildItem -LiteralPath $Path -Recurse -Force | Sort-Object FullName | ForEach-Object { "$($_.FullName)|$(if (-not $_.PSIsContainer) { "$($_.LastWriteTimeUtc.Ticks)|$((Get-FileHash -LiteralPath $_.FullName).Hash)" })" }) -join "`n" }
}

Describe 'Script file' {
    It 'parses, is ASCII and has one version everywhere' {
        $errors = $null; [void][Management.Automation.Language.Parser]::ParseInput($Source, [ref]$null, [ref]$errors); $errors.Count | Should -Be 0
        $Source | Should -Not -Match '[^\x00-\x7F]'
        $v = [regex]::Match($Source, "(?m)^\`$ScriptVersion = '([^']+)'").Groups[1].Value
        [regex]::Match($Source, '(?m)^\s+Version:\s+(\S+)').Groups[1].Value | Should -Be $v
        $root = Split-Path $PSScriptRoot
        [regex]::Match([IO.File]::ReadAllText("$root\CITATION.cff"), '(?m)^version:\s*"?([^"\s]+)').Groups[1].Value | Should -Be $v
        [regex]::Match([IO.File]::ReadAllText("$root\CHANGELOG.md"), '(?m)^## \[(\d[^\]]*)\]').Groups[1].Value | Should -Be $v
    }
    It 'calls only commands that read, format or write the report' {
        $own = @($Ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
        $ok = 'Add-Member', 'Add-Type', 'ConvertFrom-Json', 'ConvertTo-Csv', 'ConvertTo-Json', 'ForEach-Object', 'Get-ChildItem', 'Get-CimInstance', 'Get-Date', 'Get-ExecutionPolicy', 'Get-Item',
            'Get-ItemProperty', 'Get-Location', 'Get-NetTCPConnection', 'Get-WinEvent', 'Group-Object', 'Import-Csv', 'Join-Path', 'Measure-Object', 'New-Item', 'New-Object', 'Out-Null', 'Resolve-Path', 'Select-Object',
            'Sort-Object', 'Split-Path', 'Test-Path', 'Where-Object', 'Write-Host', 'Write-Output', 'Write-Warning'
        $used = @($Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ } | Sort-Object -Unique)
        @($used | Where-Object { $_ -notin $own -and $_ -notin $ok }) | Should -BeNullOrEmpty
        @($Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'New-Item' }, $true)).Count | Should -Be 1 -Because 'only the report folder is created'
    }
    It 'has no network, process or file-changing .NET call outside the report writer' {
        $calls = @($Ast.FindAll({ $args[0] -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true))
        $bad = '^(Delete|Move|Copy|CopyTo|MoveTo|Replace|SetAttributes|SetLastWriteTime\w*|Create(Directory|Text)?|AppendAll\w*|WriteAll\w+|OpenWrite|SetValue|DeleteValue|Start|Kill|Send\w*|Connect\w*|Download\w*|Upload\w*|InvokeScript|Invoke\w*)$'
        $hit = foreach ($c in $calls) {
            if ([string]$c.Member -notmatch $bad) { continue }
            $f = $c; while ($f -and $f -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $f = $f.Parent }
            if ("$($c.Expression)" -match '^\[regex\]|SHA256\]|^\(.*-replace|^\[string\]|^\$\w+$|^\(\[string\]' -and [string]$c.Member -in 'Replace', 'Create') { continue }   # text and hash objects
            if ($f -and $f.Name -eq 'Write-Reports') { continue }
            $c.Extent.Text
        }
        $hit | Should -BeNullOrEmpty
        @($Ast.FindAll({ $args[0] -is [Management.Automation.Language.TypeExpressionAst] }, $true) | ForEach-Object { $_.TypeName.FullName } | Where-Object { $_ -match '^(System\.)?(Net\.(?!IPAddress$)|Diagnostics\.Process)|Registry|ScriptBlock' }) | Should -BeNullOrEmpty
        @($Ast.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] -and $args[0].GetCommandName() -eq 'New-Object' }, $true) | ForEach-Object { $_.Extent.Text } | Where-Object { $_ -match 'Net\.|WebClient|Sockets|ComObject' }) | Should -BeNullOrEmpty
    }
    It 'never says clean or not compromised' { $Source | Should -Not -Match '(?i)\bnot compromised\b|\bis clean\b|"Clean"|''Clean''' }
}

Describe 'Halo version' {
    It '<V> (<C>) is <S>' -ForEach $VersionCases { Get-VersionState $V $C | Should -Be $S }
    It 'calls different answers a conflict, and nothing unknown' {
        (Resolve-HaloVersion @('2.250.112', '2.264.9') '').State | Should -Be 'Conflict'
        (Resolve-HaloVersion @('2.264.9', 'x') '').State | Should -Be 'Conflict'
        (Resolve-HaloVersion @() '').State | Should -Be 'Unknown'
        (Resolve-HaloVersion @('2.264.9', '2.264.9') 'beta').State | Should -Be 'Fixed'
    }
}

Describe 'Discovery' {
    BeforeAll {
        foreach ($p in 'one\api', 'one\auth', 'two\api', 'two\auth', 'plain') { [void](New-Item -ItemType Directory -Path "$TestDrive\iis\$p" -Force) }
        '{}' | Set-Content "$TestDrive\iis\one\api\appsettings.json"; '{}' | Set-Content "$TestDrive\iis\two\api\appsettings.json"
        $env:H2S_TEST = "$TestDrive\iis"
        $script:Conf = '<configuration><system.applicationHost><sites><site name="Halo A" id="1"><application path="/" applicationPool="PoolA"><virtualDirectory path="/" physicalPath="%H2S_TEST%\one" /></application><application path="/api" applicationPool="PoolApi"><virtualDirectory path="/" physicalPath="%H2S_TEST%\one\api" /></application></site><site name="Shop" id="2"><application path="/"><virtualDirectory path="/" physicalPath="%H2S_TEST%\plain" /></application><application path="/desk" applicationPool="PoolB"><virtualDirectory path="/" physicalPath="%H2S_TEST%\two" /></application><logFile directory="E:\logs" enabled="false" /></site><siteDefaults><logFile logFormat="W3C" directory="D:\iis" /></siteDefaults><applicationDefaults applicationPool="Def" /></sites></system.applicationHost></configuration>'
    }
    AfterAll { Remove-Item Env:\H2S_TEST -ErrorAction SilentlyContinue }
    It 'finds several installations in custom folders, with their pools' {
        $f = @(Find-HaloInstalls @(Get-IisSites $Conf) @("$TestDrive\iis\one\"))
        @($f.Folder | Where-Object { $_ -like "$TestDrive*" }) | Should -Be "$TestDrive\iis\one", "$TestDrive\iis\two"
        $f[0].Pools | Should -Be 'PoolA', 'PoolApi'; $f[1].Pools | Should -Be 'PoolB'
    }
    It 'reads the log settings of a site and the defaults' {
        $s = @(Get-IisSites $Conf); $s[0].LogDir | Should -Be 'D:\iis'; $s[0].LogOn | Should -BeTrue; $s[1].LogDir | Should -Be 'E:\logs'; $s[1].LogOn | Should -BeFalse
    }
    It 'does not load an external entity' {
        'SECRETVALUE' | Set-Content "$TestDrive\ent.txt"
        try { $s = @(Get-IisSites ('<!DOCTYPE x [<!ENTITY e SYSTEM "file:///' + "$TestDrive\ent.txt".Replace('\', '/') + '">]><configuration><system.applicationHost><sites><site name="&e;" id="1"/></sites></system.applicationHost></configuration>')) } catch { $s = @() }
        "$($s.Name)" | Should -Not -Match 'SECRETVALUE'
    }
}

Describe 'Web log reading' {
    It 'follows a header that changes inside the file and counts line numbers' {
        $f = New-Log 'hdr\u_ex1.log' @($Header, '2026-12-28 08:00:00 GET / - 203.0.113.9 x 200', '#Fields: time date c-ip cs-uri-stem cs-method cs-uri-query sc-status cs(User-Agent)', '08:01:00 2026-12-28 203.0.113.9 /api/kbarticle/vote POST - 200 curl/8')
        $r = @(Read-Logs $f); $r.Count | Should -Be 1; $r[0].Kind | Should -Be 'Vote'; $r[0].Line | Should -Be 4; $r[0].Ip | Should -Be '203.0.113.9'; $r[0].Time.ToString('s') | Should -Be '2026-12-28T08:01:00'
    }
    It 'reads <_> like the plain file' -ForEach 'gz', 'zip' {
        $src = "$Fix\logs\attack\u_ex261228.log"; $p = Join-Path $TestDrive "a.log.$_"
        Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
        if ($_ -eq 'gz') { $o = [IO.File]::Create($p); $g = New-Object IO.Compression.GZipStream($o, [IO.Compression.CompressionMode]::Compress); $b = [IO.File]::ReadAllBytes($src); $g.Write($b, 0, $b.Length); $g.Dispose(); $o.Dispose() }
        else { $z = [IO.Compression.ZipFile]::Open($p, 'Create'); [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, $src, 'deep/u_ex261228.log'); [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($z, $src, '../../evil.exe'); $z.Dispose() }
        $plain = @(Read-Logs (Get-Item $src)); $r = @(Read-Logs (Get-Item $p))
        $r.Count | Should -Be $plain.Count; $r.Count | Should -BeGreaterThan 6
        if ($_ -eq 'zip') { "$LogIssues" | Should -Match '1 entry other than \.log not read'; @(Get-ChildItem $TestDrive -Recurse -Filter evil.exe).Count | Should -Be 0 }
    }
    It 'stops an archive that expands too far' {
        $p = Join-Path $TestDrive 'bomb.log.gz'; $o = [IO.File]::Create($p); $g = New-Object IO.Compression.GZipStream($o, [IO.Compression.CompressionMode]::Compress)
        $b = [Text.Encoding]::ASCII.GetBytes("$Header`r`n" + ("2026-12-28 08:00:00 GET / - 203.0.113.9 x 200`r`n" * 20000)); $g.Write($b, 0, $b.Length); $g.Dispose(); $o.Dispose()
        $old = $script:MaxArchiveChars; $script:MaxArchiveChars = 200000; try { [void](Read-Logs (Get-Item $p)) } finally { $script:MaxArchiveChars = $old }
        "$LogIssues" | Should -Match 'expands beyond the size limit'
    }
    It 'reports damage instead of hiding it: <N>' -ForEach @(
        @{ N = 'broken archive'; File = 'x.zip'; L = @('not a zip'); M = 'could not be read' }
        @{ N = 'no header'; File = 'x.log'; L = @('2026-12-28 08:00:00 GET / - 203.0.113.9 x 200'); M = 'before a #Fields: line' }
        @{ N = 'damaged line'; File = 'x.log'; L = @('#Fields: date time cs-method cs-uri-stem cs-uri-query c-ip cs(User-Agent) sc-status', 'rubbish', '2026-12-28 08:00:00 POST /api/Tickets - 203'); M = '2 damaged line' }
        @{ N = 'missing fields'; File = 'x.log'; L = @('#Fields: date time cs-method cs-uri-stem'); M = 'does not record c-ip, sc-status, cs\(User-Agent\)' }
        @{ N = 'record from the future'; File = 'x.log'; L = @('#Fields: date time cs-method cs-uri-stem c-ip cs(User-Agent) sc-status', '2099-01-01 00:00:00 GET / 203.0.113.9 x 200'); M = 'from the future' }) { [void](Read-Logs (New-Log "dmg\$File" $L)); "$LogIssues" | Should -Match $M }
    It 'reports a line over the length limit and reads the next one' {
        $r = @(Read-Logs (New-Log 'long\u.log' @($Header, ('2026-12-28 08:00:00 GET /' + ('a' * 200000) + ' - 203.0.113.9 x 200'), '2026-12-28 08:00:01 POST /api/kbarticle/vote - 203.0.113.9 curl/8 200')))
        $r.Count | Should -Be 1; "$LogIssues" | Should -Match 'over the length limit'
    }
    It 'reports a file that is locked' {
        $f = New-Log 'lock\u.log' @($Header); $h = [IO.File]::Open($f.FullName, 'Open', 'Read', 'None'); try { [void](Read-Logs $f) } finally { $h.Dispose() }
        "$LogIssues" | Should -Match 'could not be read'
    }
    It 'counts a line in two copies of one log once, and repeats in one log apart' {
        $l = '2026-12-28 08:00:00 POST /api/kbarticle/vote - 203.0.113.9 curl/8 200'
        $r = @(Read-Logs @((New-Log 'c1\u_ex1.log' @($Header, $l, $l)), (New-Log 'c2\u_ex1.log' @($Header, $l, $l)))); $r.Count | Should -Be 2; $LogDuplicates | Should -Be 2
    }
    It 'leaves out what is before the window' { @(Read-Logs (New-Log 'old\u.log' @($Header, '2026-10-01 08:00:00 POST /api/kbarticle/vote - 203.0.113.9 curl/8 200'))).Count | Should -Be 0; $LogStats[0].InWindow | Should -Be 0; $LogStats[0].Oldest | Should -Be '2026-10-01 08:00:00' }
    It 'sees through an encoded path: <_>' -ForEach '/api/%6bbarticle/vote', '/api/kbarticle%2fvote', '/%61pi/kbarticle/vote', '/api/%256bbarticle/vote', '/API//KBArticle/Vote/' {
        $r = @(Read-Logs (New-Log 'enc\u.log' @($Header, "2026-12-28 08:00:00 POST $_ - 203.0.113.9 curl/8 200"))); $r.Count | Should -Be 1; $r[0].Kind | Should -Be 'Vote'
    }
    It 'stops at the time budget and says so' {
        $script:BudgetMs = 1; try { $r = @(Read-Logs (Get-Item "$Fix\logs\attack\u_ex261228.log")) } finally { $script:BudgetMs = 0 }
        $r.Count | Should -Be 0; "$LogIssues" | Should -Match 'budget ran out'; $BudgetSteps | Should -Contain 'Web logs'; $script:BudgetSteps.Clear()
    }
    It 'names the folders that do not go back far enough' {
        [void](Read-Logs (New-Log 'ret\u.log' @($Header, '2026-12-20 08:00:00 GET / - 203.0.113.9 x 200'))); "$(Get-RetentionGap $LogStats $Since)" | Should -Match 'oldest record 2026-12-20'
        [void](Read-Logs (Get-Item "$Fix\logs\normal\u_ex261228.log")); Get-RetentionGap $LogStats $Since | Should -BeNullOrEmpty
    }
    It 'reads a proxy export, converts its time zone and rejects a time without one' {
        $r = @(Read-Logs (Get-Item "$Fix\proxy\proxy.csv")); $r.Count | Should -Be 2; $r[0].Time.ToString('s') | Should -Be '2026-12-28T08:47:00'; $r[0].Time.Kind | Should -Be 'Utc'; "$LogIssues" | Should -Match '1 row\(s\) without a timestamp with a time zone'
    }
    It 'takes the client from X-Forwarded-For only behind a private address' {
        Get-ForwardedClient '10.0.0.2' '1.1.1.1,+203.0.113.50' | Should -Be '203.0.113.50'; Get-ForwardedClient '10.0.0.2' '203.0.113.50:4711, 10.0.0.9' | Should -Be '203.0.113.50'
        Get-ForwardedClient '198.51.100.4' '213.218.161.200' | Should -Be ''; Get-ForwardedClient '10.0.0.2' 'unknown, x' | Should -Be ''
    }
}

Describe 'Web findings' {
    It 'finds nothing to act on in normal use' { @(Get-Rules @(Read-Logs (Get-Item "$Fix\logs\normal\u_ex261228.log")) | Where-Object { $_ -notmatch 'Info$' }) | Should -BeNullOrEmpty }
    It 'calls a version scan a scan' {
        $w = @(Get-WebFindings @(Read-Logs (Get-Item "$Fix\logs\scan\u_ex261228.log")) 15); @($w.Rule) | Should -Contain 'HALO-WEB-002'; @($w.Rule) | Should -Contain 'HALO-WEB-003'
        @($w.Type | Select-Object -Unique) | Should -Be 'Scan'; @($w | Where-Object Severity -EQ 'High').Count | Should -Be 0
    }
    It 'never rates a refused attempt High' { $r = Get-Rules @(Read-Logs (Get-Item "$Fix\logs\attempt\u_ex261228.log")); $r | Should -Contain 'HALO-WEB-007 Medium'; $r | Should -Contain 'HALO-WEB-001 Medium'; "$r" | Should -Not -Match 'High' }
    It 'rates the accepted sequence and the read-back High' { $r = Get-Rules @(Read-Logs (Get-Item "$Fix\logs\attack\u_ex261228.log")); $r | Should -Contain 'HALO-CORR-001 High'; $r | Should -Contain 'HALO-CORR-002 High'; $r | Should -Contain 'HALO-WEB-006 Medium' }
    It 'rates the sequence <S> when <N>' -ForEach @(
        @{ N = 'a step was refused'; S = 'Medium'; Last = '403'; Ua = 'curl/8'; Logged = $true }, @{ N = 'it came from a browser'; S = 'Medium'; Last = '200'; Ua = 'Mozilla/5.0 (x)'; Logged = $true }
        @{ N = 'the User-Agent is not logged'; S = 'Medium'; Last = '200'; Ua = ''; Logged = $false }, @{ N = 'every step was accepted'; S = 'High'; Last = '200'; Ua = ''; Logged = $true }
        @{ N = 'the renderer crashed after the code ran (500)'; S = 'High'; Last = '500'; Ua = 'curl/8'; Logged = $true }, @{ N = 'a proxy gave an error (502)'; S = 'Medium'; Last = '502'; Ua = 'curl/8'; Logged = $true }) {
        $r = @((New-Rec Ticket '08:00:00' '201' $Ua $Logged), (New-Rec Ticket '08:00:05' '201' $Ua $Logged), (New-Rec Store '08:01:00' '201' $Ua $Logged), (New-Rec Store '08:01:02' '201' $Ua $Logged), (New-Rec Preview '08:02:00' $Last $Ua $Logged))
        (Get-ExploitChain $r 15).Severity | Should -Be $S
    }
    It 'wants the steps in order, inside the window and complete' {
        Get-ExploitChain @((New-Rec Preview '08:00:00'), (New-Rec Ticket '08:01:00'), (New-Rec Ticket '08:01:05'), (New-Rec Store '08:02:00'), (New-Rec Store '08:02:02')) 15 | Should -BeNullOrEmpty
        Get-ExploitChain @((New-Rec Ticket '07:00:00'), (New-Rec Ticket '07:00:05'), (New-Rec Store '08:02:00'), (New-Rec Store '08:02:02'), (New-Rec Preview '08:03:00')) 15 | Should -BeNullOrEmpty
        Get-ExploitChain @((New-Rec Ticket '08:00:00'), (New-Rec Ticket '08:00:05'), (New-Rec Store '08:02:00'), (New-Rec Preview '08:03:00')) 15 | Should -BeNullOrEmpty
        (Get-ExploitChain @((New-Rec Vote '08:00:00' '200'), (New-Rec Store '08:02:00'), (New-Rec Store '08:02:01'), (New-Rec Preview '08:03:00' '200')) 15).Severity | Should -Be 'High'
    }
    It 'joins a preview that ended with 500 to the read-back of a tool file' { Get-Rules @((New-Rec Preview '08:02:00' '500'), (New-Rec File '08:02:05' '200')) | Should -Contain 'HALO-CORR-002 High' }
    It 'reports the administrator check of the tool only after an entry post, and from a script' {
        $w = @(Get-WebFindings @((New-Rec Ticket '08:00:00'), (New-Rec Admin '08:00:10' '200')) 15 | Where-Object Rule -EQ 'HALO-WEB-009'); "$($w.Severity) $($w.Type)" | Should -Be 'Medium PostExploitation'
        $w = @(Get-WebFindings @((New-Rec Vote '08:00:00' '200'), (New-Rec Admin '08:00:10' '401')) 15 | Where-Object Rule -EQ 'HALO-WEB-009'); "$($w.Severity) $($w.Type)" | Should -Be 'Medium ExploitationAttempt'
        "$(Get-Rules @(New-Rec Admin '08:00:10' '200'))" | Should -Not -Match 'WEB-009'; "$(Get-Rules @((New-Rec Ticket '07:00:00'), (New-Rec Admin '08:00:10' '200')))" | Should -Not -Match 'WEB-009'
        New-Rec Admin '08:00:10' '200' 'Mozilla/5.0 (x)' | Should -BeNullOrEmpty -Because 'administrators open this page in a browser'
        @(Read-Logs (New-Log 'adm\u.log' @($Header, '2026-12-28 08:00:00 GET /api/SetupTabGroup - 203.0.113.50 curl/8 200'))).Count | Should -Be 1 -Because 'the quick filter must let it through'
    }
    It 'finds the attack among 3,000 other addresses and a busy integration in reasonable time' {
        $r = New-Object System.Collections.Generic.List[object]; $t0 = [datetime]::new(2026, 12, 27, 0, 0, 0, [DateTimeKind]::Utc)
        for ($i = 0; $i -lt 3000; $i++) { $x = New-Rec Vote '07:00:00' '403'; $x.Ip = "198.18.$([int][Math]::Floor($i / 250)).$($i % 250)"; $r.Add($x) }
        foreach ($k in 'Ticket', 'Store', 'Preview') { for ($i = 0; $i -lt 3000; $i++) { $x = New-Rec $k '07:00:00'; $x.Ip = '198.51.100.99'; $x.Status = '403'; $x.Accepted = $false; $x.Time = $t0.AddSeconds($i * 10); $r.Add($x) } }
        foreach ($x in @(Read-Logs (Get-Item "$Fix\logs\attack\u_ex261228.log"))) { $r.Add($x) }
        $sw = [Diagnostics.Stopwatch]::StartNew(); $w = @(Get-WebFindings $r 15); $sw.Elapsed.TotalSeconds | Should -BeLessThan 60
        @($w | Where-Object { $_.Rule -eq 'HALO-CORR-001' -and $_.Severity -eq 'High' }).Count | Should -Be 1
    }
    It 'joins the parts of a sequence that are in different logs' {
        $a = New-Log 's1\u_ex1.log' @($Header, '2026-12-28 08:00:00 POST /api/Tickets - 203.0.113.50 curl/8 201', '2026-12-28 08:00:02 POST /api/Tickets - 203.0.113.50 curl/8 201')
        $b = New-Log 's2\u_ex1.log' @($Header, '2026-12-28 08:01:00 POST /api/EmailStore - 203.0.113.50 curl/8 201', '2026-12-28 08:01:02 POST /api/EmailStore - 203.0.113.50 curl/8 201', '2026-12-28 08:02:00 POST /api/EmailTemplate/preview - 203.0.113.50 curl/8 200')
        Get-Rules @(Read-Logs @($a, $b)) | Should -Contain 'HALO-CORR-001 High'; "$(Get-Rules @(Read-Logs $b))" | Should -Not -Match 'CORR'
    }
    It 'says that a private client address is probably a proxy' {
        $r = @(Read-Logs (New-Log 'px\u.log' @($Header, '2026-12-28 08:00:00 POST /api/kbarticle/vote - 10.0.0.2 curl/8 200'))); (Get-WebFindings $r 15)[0].Detail | Should -Match 'probably a proxy'
    }
}

Describe 'Processes and files' {
    It '<N>' -ForEach $ProcessCases {
        $m = Get-ProcessRuleMatch $P $I.Replace('SENT', 'SentItems') $C.Replace('SENT', 'SentItems') '' $(if ($U) { $U } else { '' }) @('HaloPool') @('C:\Halo\WebApp')   # not written in full: Windows logs the text of this file (4104)
        if ($R) { $m.Rule | Should -Be $R; $m.Severity | Should -Be $S } else { $m | Should -BeNullOrEmpty }
    }
    It 'rates a script that ran from the folder High, and one that only names a file Medium' {
        $f = 'C:\x\Attachments\SENT\12\r-0a1b2c.ps1'.Replace('SENT', 'SentItems')
        (Get-ScriptBlockRating $f 'x').Severity | Should -Be 'High'; (Get-ScriptBlockRating '' "Get-Item $f").Severity | Should -Be 'Medium'
        Get-ScriptBlockRating 'C:\x\hunt.ps1' $Source | Should -BeNullOrEmpty -Because 'the script must not find itself'
    }
    It 'rates port 4444 by the process that used it' { Get-PortSeverity 'C:\Windows\System32\inetsrv\w3wp.exe' | Should -Be 'High'; Get-PortSeverity 'C:\Apps\metrics.exe' | Should -Be 'Medium' }
    It 'rates files in a SentItems folder by name and marker' {
        (Get-SentFileRating 't-0a1b2c3d.rxt' $false).Severity | Should -Be 'High'; (Get-SentFileRating 'web.config' $true).Severity | Should -Be 'High'; (Get-SentFileRating 'web.config' $false).Severity | Should -Be 'Medium'
        (Get-SentFileRating 'setup.exe' $false).Severity | Should -Be 'Medium'; Get-SentFileRating 'invoice.pdf' $false | Should -BeNullOrEmpty; Get-SentFileRating 't-shirt.pdf' $false | Should -BeNullOrEmpty
    }
    It 'does not follow a junction' {
        $t = "$TestDrive\outside"; [void](New-Item -ItemType Directory "$t\Attachments\SentItems\1" -Force); 'x' | Set-Content "$t\Attachments\SentItems\1\t-0a1b2c3d.rxt"
        [void](New-Item -ItemType Directory "$TestDrive\walk" -Force); [void](New-Item -ItemType Junction -Path "$TestDrive\walk\link" -Target $t)
        $w = Get-BoundedFiles "$TestDrive\walk"; $w.Files.Count | Should -Be 0; "$($w.Notes)" | Should -Match 'reparse point not followed'
        [IO.Directory]::Delete("$TestDrive\walk\link")
    }
    It 'stops at the file limit and says so' {
        [void](New-Item -ItemType Directory "$TestDrive\many" -Force); 1..5 | ForEach-Object { 'x' | Set-Content "$TestDrive\many\$_.txt" }
        $old = $script:MaxFilesPerRoot; $script:MaxFilesPerRoot = 3; try { $w = Get-BoundedFiles "$TestDrive\many" } finally { $script:MaxFilesPerRoot = $old }
        $w.Files.Count | Should -Be 3; "$($w.Notes)" | Should -Match 'limit of 3 files'
    }
    It 'tells a file that it cannot read apart from one without the marker' {
        $p = "$TestDrive\web.config"; '<add name="X-Raven-Child-Config" />' | Set-Content $p; Test-FileMarker $p $ConfigMarker | Should -BeTrue
        $h = [IO.File]::Open($p, 'Open', 'Read', 'None'); try { $null -eq (Test-FileMarker $p $ConfigMarker) | Should -BeTrue } finally { $h.Dispose() }
    }
}

Describe 'Halo evidence files' {
    BeforeAll { function Import-Text([string]$Name, [string]$Text) { $p = Join-Path $TestDrive $Name; [IO.File]::WriteAllText($p, $Text); $r = Import-EvidenceFile $p $EvidenceSchema[$Name]; if (-not $r.Problem) { $r.Problem = Get-EvidenceProblem $Name $r.Rows }; $r } }
    It 'accepts a file with only a header, and ; as the delimiter' {
        $r = Import-Text 'marker_records.csv' "source_table,record_id,record_date,marker`r`n"; [string]$r.Problem | Should -Be ''; @($r.Rows).Count | Should -Be 0
        $r = Import-Text 'sql_custom_fields.csv' "fiid;finame`r`n4;Count, all`r`n"; [string]$r.Problem | Should -Be ''; $r.Rows[0].finame | Should -Be 'Count, all'
    }
    It 'reads the empty date of Halo as no date: <_>' -ForEach '1899-12-30 00:00:00.000', '1900-01-05 00:00:00.000', 'NULL' {
        $r = Import-Text 'marker_records.csv' "source_table,record_id,record_date,marker`nemailstore,1,$_,RAVEN-WKHTML`nfaults,2,2026-12-28 08:47:00.123,RAVEN-WKHTML"
        [string]$r.Problem | Should -Be ''; $r.Rows[0].record_date | Should -BeNullOrEmpty; $r.Rows[1].record_date | Should -BeOfType [datetime]
    }
    It 'rejects the whole file: <N>' -ForEach @(
        @{ N = 'missing column'; F = 'sql_custom_fields.csv'; T = "fiid`n1"; M = 'missing column' }, @{ N = 'empty file'; F = 'sql_custom_fields.csv'; T = ''; M = 'empty' }
        @{ N = 'extra column that can hold a secret'; F = 'api_applications.csv'; T = "description,creation_date,createdby_agent_id,AgentId,apiKey1LastUseDate,apiKey2LastUseDate,clientsecret`na,2026-12-01,1,1,,,SECRETVALUE"; M = 'not in the specification' }
        @{ N = 'local date format'; F = 'control_changes.csv'; T = "adate,aunum,avalue`n28/12/2026 09:00,1,x"; M = 'is not a date' }, @{ N = 'short row'; F = 'control_changes.csv'; T = "adate,aunum,avalue`n2026-12-28"; M = 'too few columns' }
        @{ N = 'unknown marker'; F = 'marker_records.csv'; T = "source_table,record_id,record_date,marker`nfaults,1,2026-12-28,SECRETVALUE"; M = 'unknown marker' }
        @{ N = 'unknown channel'; F = 'instance.csv'; T = "version,channel,internet_exposed,export_from_utc,exported_at_utc`n2.250.115,SECRETVALUE,yes,2026-11-01,2026-12-29"; M = 'channel must be' }) {
        $r = Import-Text $F $T; $r.Problem | Should -Match $M; $r.Problem | Should -Not -Match 'SECRETVALUE'
    }
}

Describe 'Redaction' {
    It 'removes the secret from: <_>' -ForEach 'password=SECRETVALUE9', 'Authorization: Bearer SECRETVALUE9abc', '"api_key": "SECRETVALUE9 x"', 'net user bob SECRETVALUE9 /add', 'tool.exe -p SECRETVALUE9', "connectionstring='Server=a;SECRETVALUE9'", 'client_secret=SECRETVALUE9', 'EncryptionThumbprint: SECRETVALUE9' { Protect-Evidence $_ | Should -Not -Match 'SECRETVALUE9' }
    It 'removes long encoded text, mail names and control characters, and keeps a SHA-256' {
        Protect-Evidence ('x ' + ('QUJD' * 20)) | Should -Not -Match 'QUJDQUJD'; Protect-Evidence 'jane.doe@corp.example' | Should -Be '[MAIL]@corp.example'
        Protect-Evidence "a$([char]27)[31mb`r`nc" | Should -Not -Match '[\x00-\x1f]'; Protect-Evidence ('sha256:' + ('a1' * 32)) | Should -Match ('a1' * 32)
    }
    It 'keeps only the names of query parameters' { Get-SafeUrl '/api/x' 'token=abc&user=bob' | Should -Be '/api/x?token=..&user=..' }
    It 'guards a cell that Excel would run: <_>' -ForEach '=1+1', '+1', '-1', '@x', ' =1' { Get-SafeCsvText $_ | Should -Be "'$_" }
}

Describe 'Redaction speed' { It 'handles a long hostile line quickly' { $sw = [Diagnostics.Stopwatch]::StartNew(); [void](Protect-Evidence ('a-' * 30000)); [void](Protect-Evidence ('password' * 5000)); $sw.Elapsed.TotalSeconds | Should -BeLessThan 5 } }

Describe 'Verdict and exit code' {
    It 'High <H>, Medium <M>, Exposure <E>, gaps <G> gives <X>' -ForEach @(
        @{ H = 1; M = 1; E = 1; G = $true; X = 2 }, @{ H = 0; M = 1; E = 1; G = $true; X = 1 }, @{ H = 0; M = 0; E = 1; G = $true; X = 4 }, @{ H = 0; M = 0; E = 0; G = $true; X = 3 }, @{ H = 0; M = 0; E = 0; G = $false; X = 0 }) {
        Get-HuntExitCode ([pscustomobject]@{ High = $H; Medium = $M; Exposure = $E }) $G | Should -Be $X
        Get-ProcessExitCode $X $true | Should -Be ([int]($X -ne 0)); Get-ProcessExitCode $X $false | Should -Be $X
    }
    It 'treats an unknown coverage state as a failure, and an absent optional source not as a gap' {
        Test-CoverageGap 'Not available' $true | Should -BeFalse; Test-CoverageGap 'Not available' $false | Should -BeTrue; Test-CoverageGap 'Access denied' $true | Should -BeTrue
        Set-Coverage 'x' 'something'; $script:Coverage['x'].State | Should -Be 'Read failed'; $script:Coverage.Clear()
    }
    It 'keeps the summary line short and valid' {
        $run = New-RunInfo '1' 'id' (Get-Date) (Get-Date) (Get-Date) '2026-12-29'
        $s = Get-RunSummary ([pscustomobject]@{ High = 0; Medium = 0; Exposure = 0 }) @('a') $false @(1..99 | ForEach-Object { 'HALO-WEB-{0:d3}' -f $_ }) $run ('C:\' + ('x' * 900)) 0 $false $false 'offline'
        $l = ConvertTo-SummaryLine $s; $l.Length | Should -BeLessOrEqual 1000; ($l | ConvertFrom-Json).exitCode | Should -Be 3
    }
    It 'names a parameter problem: <M>' -ForEach @(
        @{ P = @{ OnlyIisLogs = $true; HaloRoot = @('C:\') }; M = 'reads only web logs' }, @{ P = @{ OfflineOnly = $true }; M = 'needs evidence' }, @{ P = @{ OfflineOnly = $true; OnlyIisLogs = $true }; M = 'needs -LogPath' }
        @{ P = @{ LogPath = @('C:\no\such\path') }; M = 'path not found' }, @{ P = @{ Since = [datetime]'2099-01-01' }; M = 'future' }) { $q = @{ Since = $Since }; foreach ($k in $P.Keys) { $q[$k] = $P[$k] }; Get-ParameterProblem $q | Should -Match $M }
}

Describe 'Event logs' {
    It 'gives a missing log its own state' { (Read-Events 'Valystrum-No-Such-Log' 1 { }).State | Should -Be 'Not available' }
    It 'counts events, and stops at the time budget' {
        $e = { [pscustomobject]@{ Id = 1 } }
        function Get-WinEvent { param($ListLog, $FilterHashtable, $LogName, $FilterXPath, [switch]$Oldest, $MaxEvents, $ErrorAction) if ($ListLog) { [pscustomobject]@{ IsEnabled = $true } } elseif ($Oldest) { [pscustomobject]@{ TimeCreated = $script:OldestTime } } else { 1..500 | ForEach-Object { [pscustomobject]@{ Id = $_ } } } }
        $script:OldestTime = $Since.AddDays(-1); $r = Read-Events 'x' 1 $e; $r.State | Should -Be 'Successfully inspected'; $r.Count | Should -Be 500
        $script:OldestTime = $Since.AddDays(9); (Read-Events 'x' 1 $e).State | Should -Be 'Incomplete'
        $script:BudgetMs = 1; try { $r = Read-Events 'x' 1 $e } finally { $script:BudgetMs = 0; $script:BudgetSteps.Clear() }; $r.State | Should -Be 'Incomplete'; $r.Count | Should -Be 0
    }
    It 'reads the command line from a PowerShell start (400)' {
        $t = "`tNewEngineState=Available`r`n`tHostName=ConsoleHost`r`n`tHostApplication=powershell.exe -NoProfile -File C:\x\Attachments\SENT\12\r-0a1b2c.ps1`r`n`tEngineVersion=5.1.26100.1`r`n".Replace('SENT', 'SentItems')
        $c = Get-StartedCommand $t; $c | Should -Match '^powershell\.exe -NoProfile -File .*ps1$'; $m = Get-ProcessRuleMatch '' 'powershell.exe' $c '' '' @() @(); "$($m.Rule) $($m.Severity)" | Should -Be 'HALO-PROC-001 High'
        Get-StartedCommand 'NewEngineState=Available' | Should -Be ''
    }
    It 'knows a crash of the renderer from other errors with the same number' {
        $e = { param($p, $n) [pscustomobject]@{ ProviderName = $p; Properties = @([pscustomobject]@{ Value = $n }) } }
        Test-RendererCrash (& $e 'Application Error' 'wkhtmltoimage.exe') | Should -BeTrue; Test-RendererCrash (& $e 'Application Error' 'notepad.exe') | Should -BeFalse; Test-RendererCrash (& $e '.NET Runtime' 'wkhtmltoimage.exe') | Should -BeFalse
    }
    It 'reads event data as text' {
        $evt = New-Object psobject; $evt | Add-Member ScriptMethod ToXml { '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData><Data Name="ServiceName">$(calc)</Data></EventData></Event>' }; (Get-EvtData $evt).ServiceName | Should -Be '$(calc)'
    }
}

Describe 'End to end' {
    BeforeAll {
        $tree = Join-Path $TestDrive 'reports'; $sent = "$tree\Attachments\SentItems\12345"; [void](New-Item -ItemType Directory $sent -Force)
        '<configuration><add name="X-Raven-Child-Config" value="1" /></configuration>' | Set-Content "$sent\web.config"; 'text' | Set-Content "$sent\t-0a1b2c3d.rxt"; 'text' | Set-Content "$sent\invoice.pdf"
        $hash = (Get-FileHash "$sent\t-0a1b2c3d.rxt").Hash; $ioc = "$TestDrive\ioc.json"; "{`"sha256`": [`"$hash`"]}" | Set-Content $ioc
        $all = @($IocCatalogue.Rule + ([regex]::Matches($Source, 'HALO-[A-Z]+-\d{3}') | ForEach-Object Value) | Sort-Object -Unique) -join "','"
        $script:Before = (Get-TreeState $Fix) + (Get-TreeState $tree)
        $jobs = [ordered]@{
            attack     = "-OfflineOnly -LogPath '$Fix\logs\attack' -HaloEvidencePath '$Fix\evidence\attack' -HaloReportsPath '$tree' -PrivateIocFile '$ioc' -Json -JsonLines -ExitCode"
            scan       = "-OnlyIisLogs -LogPath '$Fix\logs\scan' -ExitCode"
            attempt    = "-OnlyIisLogs -LogPath '$Fix\logs\attempt' -ExitCode"
            normal     = "-OfflineOnly -LogPath '$Fix\logs\normal' -HaloEvidencePath '$Fix\evidence\clean' -ExitCode"
            affected   = "-OfflineOnly -LogPath '$Fix\logs\normal' -HaloEvidencePath '$Fix\evidence\affected' -ExitCode"
            mixed      = "-OfflineOnly -LogPath '$Fix\logs\attempt' -HaloEvidencePath '$Fix\evidence\affected' -ExitCode"
            excluded   = "-OnlyIisLogs -LogPath '$Fix\logs\attack' -ExcludeRule '$($all.Replace("','", ','))' -ExitCode"
            remediate  = "-OnlyIisLogs -LogPath '$Fix\logs\normal' -RemediationsExitCode"
            nocode     = "-OnlyIisLogs -LogPath '$Fix\logs\attack' -SummaryOnly"
            badcombo   = "-OnlyIisLogs -LogPath '$Fix\logs\normal' -HaloRoot C:\ -ExitCode"
            badout     = "-OnlyIisLogs -LogPath '$tree' -OutDir '$tree\out' -ExitCode"
            badpath    = "-OfflineOnly -LogPath C:\no\such\path -RemediationsExitCode"
            badioc     = "-OnlyIisLogs -LogPath '$Fix\logs\normal' -PrivateIocFile https://example.com/x.json -ExitCode"
            secrets    = "-OnlyIisLogs -LogPath '$Fix\logs\secrets' -Json -JsonLines -ExitCode"
        }
        # All runs at the same time: each is its own process with its own report folder
        $exe = (Get-Process -Id $PID).Path; $running = [ordered]@{}; $script:Run = @{}
        foreach ($n in $jobs.Keys) {
            $si = New-Object Diagnostics.ProcessStartInfo $exe; $si.UseShellExecute = $false; $si.RedirectStandardOutput = $true; $si.RedirectStandardError = $true; $si.CreateNoWindow = $true
            $cmd = "& '$ScriptPath' $($jobs[$n])$(if ($jobs[$n] -notlike '*-OutDir*') { " -OutDir '$TestDrive\out-$n'" }); exit `$LASTEXITCODE"
            $si.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command `"$cmd`""
            $p = [Diagnostics.Process]::Start($si); $running[$n] = @($p, $p.StandardOutput.ReadToEndAsync(), $p.StandardError.ReadToEndAsync())
        }
        foreach ($n in $running.Keys) {
            $p, $o, $e = $running[$n]; if (-not $p.WaitForExit(120000)) { $p.Kill(); throw "run '$n' did not end" }
            $csv = @(Get-ChildItem "$TestDrive\out-$n" -Filter *.csv -ErrorAction SilentlyContinue)[0]; $lines = @($o.Result -split "\r?\n" | Where-Object { $_ })
            $script:Run[$n] = [pscustomobject]@{ Code = $p.ExitCode; Out = $o.Result; Err = $e.Result; Lines = $lines; Json = $(try { @($lines | Where-Object { $_.StartsWith('{') })[-1] | ConvertFrom-Json } catch { $null }); Csv = $csv; Rows = @(if ($csv) { Import-Csv $csv.FullName -Encoding UTF8 }) }
        }
        $script:After = (Get-TreeState $Fix) + (Get-TreeState $tree)
    }
    It '<N> ends with exit code <X>' -ForEach @(
        @{ N = 'attack'; X = 2 }, @{ N = 'scan'; X = 1 }, @{ N = 'attempt'; X = 1 }, @{ N = 'normal'; X = 3 }, @{ N = 'affected'; X = 4 }, @{ N = 'mixed'; X = 1 }, @{ N = 'excluded'; X = 3 }
        @{ N = 'remediate'; X = 1 }, @{ N = 'nocode'; X = 0 }, @{ N = 'badcombo'; X = 3 }, @{ N = 'badout'; X = 3 }, @{ N = 'badpath'; X = 1 }, @{ N = 'badioc'; X = 3 }, @{ N = 'secrets'; X = 1 }) {
        $Run[$N].Code | Should -Be $X -Because $Run[$N].Out; $Run[$N].Err | Should -BeNullOrEmpty; $Run[$N].Out | Should -Not -Match 'Step: .*Read failed|Exception'
    }
    It 'reports the attack from every source, also when the server is fixed today' {
        $r = $Run.attack; $rules = @($r.Rows.RuleId | Sort-Object -Unique)
        foreach ($x in 'HALO-CORR-001', 'HALO-CORR-002', 'HALO-CORR-003', 'HALO-WEB-001', 'HALO-WEB-005', 'HALO-WEB-006', 'HALO-FILE-001', 'HALO-FILE-002', 'HALO-FILE-005', 'HALO-PROC-002', 'HALO-DB-001', 'HALO-DB-002', 'HALO-DB-003', 'HALO-DB-004', 'HALO-DB-005', 'HALO-DB-006') { $rules | Should -Contain $x }
        $rules | Should -Not -Contain 'HALO-VER-001'; "$($r.Rows.Detail)" | Should -Match '2\.264\.9.*patching does not remove an attacker'; $r.Json.verdict | Should -Be 'High'
        @($r.Rows | Where-Object { $_.Check -eq 'Password override setting changed' -and $_.Severity -eq 'Medium' }).Count | Should -Be 1; "$($r.Rows.Detail)" | Should -Match 'public and unpatched after 2026-12-28 08:00 UTC'
        "$($r.Rows.Detail)" | Should -Not -Match 'invoice\.pdf'
    }
    It 'keeps scans and attempts apart from success' {
        $Run.scan.Json.attemptsOnly | Should -BeTrue; $Run.scan.Json.attempts | Should -Be 0; $Run.attempt.Json.attemptsOnly | Should -BeTrue; $Run.attempt.Json.outcomeUnknown | Should -BeTrue; $Run.attempt.Json.attempts | Should -Be 2
    }
    It 'finds nothing in normal use, and says what that does not mean' {
        $Run.normal.Json.verdict | Should -Be 'CoverageGap'; $Run.normal.Json.high + $Run.normal.Json.medium + $Run.normal.Json.exposure | Should -Be 0
        $Run.normal.Out | Should -Match 'No indicators observed in the inspected evidence\. That does not rule out a compromise\.'
    }
    It 'shows a version and an attempt next to each other' { $Run.mixed.Json.exposure | Should -Be 1; $Run.mixed.Json.medium | Should -BeGreaterThan 0 }
    It 'calls missing database evidence a gap in a logs-only run' { @($Run.scan.Rows | Where-Object { $_.Check -eq 'Coverage: Halo database' -and $_.EvidenceType -eq 'CoverageGap' }).Count | Should -Be 1 }
    It 'keeps exclusions visible' { @($Run.excluded.Json.excludedRules).Count | Should -BeGreaterThan 30; "$($Run.excluded.Rows.Detail)" | Should -Match 'HALO-CORR-001 left out: 1 High' }
    It 'prints one line of JSON with -SummaryOnly, and an error with a parameter problem' { $Run.nocode.Lines.Count | Should -Be 1; $Run.nocode.Json.exitCode | Should -Be 2; $Run.badcombo.Json.error | Should -Match '-OnlyIisLogs'; $Run.badcombo.Csv | Should -BeNullOrEmpty; $Run.badout.Json.error | Should -Match 'outside the evidence' }
    It 'leaves the secrets of a log out of every output' {
        $o = $Run.secrets.Out + $Run.secrets.Err + ((Get-ChildItem "$TestDrive\out-secrets" | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join ' '); $o | Should -Match 'HALO-WEB-007'
        $o | Should -Not -Match 'SECRETVALUE|jane\.doe'; @(Get-ChildItem "$TestDrive\out-secrets").Count | Should -Be 3
    }
    It 'writes the same findings to CSV, JSON and JSON Lines' {
        $c = $Run.attack.Csv.FullName; $j = @([IO.File]::ReadAllText([IO.Path]::ChangeExtension($c, '.json')) | ConvertFrom-Json | ForEach-Object { $_ }); $l = @([IO.File]::ReadAllLines([IO.Path]::ChangeExtension($c, '.jsonl')) | ForEach-Object { $_ | ConvertFrom-Json })
        $rows = $Run.attack.Rows; $j.Count | Should -Be $rows.Count; $l.Count | Should -Be ($rows.Count + 1); $l[-1].RecordType | Should -Be 'Summary'; $l[-1].coverageGaps.Count | Should -Be $l[-1].gaps
        $raw = [IO.File]::ReadAllText([IO.Path]::ChangeExtension($c, '.json'))
        for ($i = 0; $i -lt $rows.Count; $i++) { foreach ($k in 'Severity', 'Check', 'RuleId', 'EvidenceType', 'SourceLineNumber', 'CorrelationId') { [string]$l[$i].$k | Should -Be ([string]$j[$i].$k); $rows[$i].$k.TrimStart("'") | Should -Be ([string]$j[$i].$k) } }
        $raw | Should -Match '"TimestampUTC":\s*"2026-12-28T08:48:1'
    }
    It 'has the documented columns in order, a BOM and the documented name' {
        $c = $Run.attack.Csv; $c.Name | Should -Match '^Valystrum-Halo2Shell-Hunt_[^_]+.*_\d{8}-\d{6}\.csv$'; [IO.File]::ReadAllBytes($c.FullName)[0..2] | Should -Be 0xEF, 0xBB, 0xBF
        ($Run.attack.Rows[0].PSObject.Properties.Name -join ',') | Should -Be 'Severity,Check,Detail,Host,Tool,EvidenceType,Confidence,RuleId,TimestampUTC,SourceFile,SourceLineNumber,SourceIP,HttpMethod,HttpStatus,MatchedIndicators,CorrelationId,RecommendedAction,ToolVersion,RunId,RunStartUTC,RunEndUTC,HuntSinceUTC,CatalogueAsOf'
    }
    It 'changes nothing in the evidence and writes only the reports' { $After | Should -Be $Before; @(Get-ChildItem "$TestDrive\out-*" -Recurse -File | Where-Object { $_.Name -notmatch '^Valystrum-Halo2Shell-Hunt_.*\.(csv|json|jsonl)$' }).Count | Should -Be 0 }
}
