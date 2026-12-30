# Contributing

Thank you for helping. Security problems in the script itself: [SECURITY.md](SECURITY.md), not a public issue.

## Never include

Hunt reports, customer names, real logs, secrets, or exploit code and links to it. Rewrite an example with addresses from
`203.0.113.0/24` and names such as `halo.example`.

## An indicator

1. It needs a public source that you read yourself. No source means no indicator. Hashes are never guessed.
2. Add a record to `data/indicators.json`, with an honest `basis`, `confidence` and `false_positives`. Addresses need `expires`.
3. Run `.\tools\Sync-Iocs.ps1 -Write`. It checks the catalogue and updates the script and `docs/IOCS.md`. Do not edit those parts by hand.
4. Add the source to `docs/SOURCES.md`, also when it contradicts another one.

A single request, address or User-Agent is never High. High needs something that is there after the attack worked.

## Code

- One file, without modules, for Windows PowerShell 5.1 and PowerShell 7. ASCII only.
- Read-only and offline: no command that changes something, no connection. A test checks the list of commands.
- Text from evidence goes to the output through `Add-Finding`, which removes secrets.
- Anything that cannot be read becomes a coverage gap, never silence.
- A new rule needs a test that finds it, and a test with normal activity that it leaves alone.

## Checks before a pull request

```powershell
Install-Module Pester, PSScriptAnalyzer, InjectionHunter -Scope CurrentUser
Invoke-Pester .\tests                 # in powershell.exe and in pwsh.exe
.\tools\Sync-Iocs.ps1
.\tools\Test-IocFreshness.ps1
```

CI also runs PSScriptAnalyzer and InjectionHunter. Add a line to `CHANGELOG.md` under Unreleased.

## A release (maintainers)

1. Read every source again, update `last_verified`, and run `.\tools\Test-IocFreshness.ps1 -Strict`.
2. Set the version in the script (twice), `CITATION.cff` and `CHANGELOG.md`.
3. Push a tag such as `v1.0.0-rc.1`. The workflow tests it and makes a **draft** release; a tag with `-` becomes a pre-release.
4. Read the draft, check the files, and publish it by hand.
