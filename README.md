# Valystrum Halo2Shell Hunt

Read-only PowerShell script that looks for signs of a compromise on **self-hosted Halo servers** (HaloPSA, HaloITSM,
HaloCRM) after **Halo2Shell**: CVE-2026-160777 and CVE-2026-160778.

It checks the Halo version, the SentItems folders, IIS, HTTPERR and proxy logs, Windows event logs, running processes and
connections, and small CSV exports from the Halo database that a database administrator prepares. The indicators come from
Halo, Huntress, the CVE records and published analyses of the tool, 27 to 30 December 2026 ([docs/SOURCES.md](docs/SOURCES.md)).

It changes nothing on the server, sends nothing, tests no vulnerability, and needs no password or API key. Its only output is
a CSV report (and JSON or JSON Lines beside it when asked) and a one-line summary.

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

> **Pre-release.** Tested with synthetic data, on a Windows Server 2025 lab server with a stand-in for Halo, and on Halo's empty
> starter database. It has not run on a real Halo server yet: see [Limitations](#limitations).

> **Patching is not enough.** The update stops new attacks. It does not remove an attacker who came in before it, and this
> script does not either. No findings does not clear a server.

---

## The vulnerability

| | |
|---|---|
| CVE-2026-160777 | Authentication bypass through the Slack import in `/api/Tickets`. CVSS 9.8. No login needed. |
| CVE-2026-160778 | Missing authorization in `/api/kbarticle/vote`. CVSS 8.1. Needs a feedback setting. |
| Affected | Every version before **2.250.115** (stable) or **2.264.9** (beta) |
| Fixed | 2.250.115 stable, 2.264.9 beta, and later |
| Result | An administrator API key, then commands on the web server, possibly as SYSTEM |
| Exploited | Halo confirmed exploitation of some unpatched self-hosted servers on 28 December 2026. That is about the chain; Halo and Huntress do not say that CVE-2026-160778 was used on its own. Neither CVE was in the CISA KEV catalogue on 29 December. |

| Date (UTC) | |
|---|---|
| 27 Dec 2026, 21:39 | Halo opens the incident |
| 27 Dec, 22:37 | Halo takes its hosted service offline |
| 28 Dec, 06:25 | Hosted service patched and back |
| 28 Dec, 08:47 | First attack that Huntress describes |
| 28 Dec, 15:58 | Halo confirms exploitation of self-hosted servers |
| 28 Dec, 18:50 | Halo publishes its compromise checks |

Halo asks **every** self-hosted customer to run the checks, whatever the date of the upgrade.

## Self-hosted or hosted by Halo?

| | What to do |
|---|---|
| **You host Halo yourself** | Run this script on the web server, and have the database exports made. When SQL Server is on another computer, review that one too. |
| **Halo hosts it** | This script cannot check that server, and a run on your own computer says nothing about it. Follow the [Halo status page](https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306). In Halo, review the API applications, agents, recent setting changes and integrations. Ask Halo Support in writing whether your instance was accessed. |

## Quick start

On the Halo web server, in PowerShell **as Administrator**:

```powershell
.\Valystrum-Halo2Shell-Hunt.ps1 -HaloReportsPath 'D:\Halo\Reports' -HaloEvidencePath 'C:\IR\halo-export' -OutDir 'C:\IR'
```

- `-HaloReportsPath` is the reports folder that is set in Halo. The SentItems folder is under it.
- `-HaloEvidencePath` holds the database exports: [docs/EVIDENCE-EXPORT.md](docs/EVIDENCE-EXPORT.md) has the queries.

Both are optional. What is missing shows up in the report as a coverage gap.

```powershell
# Collected logs on another computer: nothing on this computer is inspected
.\Valystrum-Halo2Shell-Hunt.ps1 -OfflineOnly -LogPath C:\Collected\logs -OutDir C:\IR -Json

# Only the web logs, with a time limit
.\Valystrum-Halo2Shell-Hunt.ps1 -OnlyIisLogs -MaxMinutes 15 -OutDir C:\IR

# RMM: one line of JSON and an exit code
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Valystrum-Halo2Shell-Hunt.ps1 -SummaryOnly -JsonLines -ExitCode -OutDir C:\ProgramData\Valystrum\Reports
```

RMM, Intune and N-able examples, proxy logs and merging many reports: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

### Download and verify

A release holds the script, `SHA256SUMS` and a build provenance attestation:

```powershell
(Get-FileHash .\Valystrum-Halo2Shell-Hunt.ps1).Hash   # compare with SHA256SUMS
gh attestation verify .\Valystrum-Halo2Shell-Hunt.ps1 --repo valystrum/Valystrum-Halo2Shell-Hunt
```

## What it checks

1. **Halo evidence exports.** API applications, records with a default name of the tool, custom fields that run SQL, agent
   password changes, setting changes.
2. **Installation and version.** Halo folders from the IIS configuration, the documented default folder and `-HaloRoot`; the
   version from file metadata and from the operator. Different answers are a conflict. Unknown never counts as fixed.
3. **SentItems and Halo folders.** Files with the names that the tool uses, its `web.config`, other scripts and programs, new
   ASP or PHP pages.
4. **IIS, HTTPERR and proxy logs.** Reads of a SentItems folder, the tool's User-Agent, listed addresses, votes and template
   previews by a script, the tool's check of its new administrator key, and the full sequence from one client: ticket posts or
   a vote, stored emails, template preview. A preview that ended with HTTP 500 counts too: the renderer can crash after the
   code ran.
5. **Event logs and EDR export.** Process creation (4688, Sysmon), PowerShell starts (400, which Windows logs by default),
   script blocks, Defender, services, tasks, accounts, cleared logs, allowed connections, `xp_cmdshell`, crashes of the HTML
   renderer.
6. **Running processes and connections**, and Halo workers that started before the update was installed.
7. **Changes after the first suspect request**: services, tasks, accounts, agent passwords, settings and renderer crashes.

All rules, with their source, confidence and known false positives: [docs/IOCS.md](docs/IOCS.md).

## Coverage: which evidence can show what

| | Web logs | Database exports | Files | Event logs, EDR |
|---|---|---|---|---|
| Version scan | yes | no | no | no |
| Stage 1: administrator API key | the requests, not the result | **yes** | no | no |
| Stage 2: files and commands | the read-back | leftovers | until the tool cleans up | **yes**, when auditing was on |
| What the attacker did in Halo | partly | partly | no | no |

A run on the server without database exports cannot rule out that someone holds an administrator API key.

## Parameters

| Parameter | |
|---|---|
| `-Since` | Start of the window, local time. Default 2026-11-01, as in Halo's own queries. |
| `-OutDir` | Report folder. Default: the current folder. It may not be inside the evidence. |
| `-HaloRoot`, `-HaloReportsPath` | Halo web folder(s) and reports folder(s) |
| `-HaloEvidencePath` | Folder with the database exports |
| `-LogPath` | Folders with collected logs (`.log`, `.gz`, `.zip`, proxy `.csv`), read instead of the logs of this server |
| `-OfflineOnly` | Do not inspect this computer, only the evidence in the paths above |
| `-OnlyIisLogs` | Only the web logs |
| `-CorrelationMinutes` | Window for linking requests from one client. Default 15. |
| `-PrivateIocFile` | Your own SHA-256 list: `{"sha256": ["..."]}`. Compared with suspicious files in SentItems folders. |
| `-ExcludeRule` | Rule IDs to leave out. Stays visible, and counts as a gap. |
| `-MaxMinutes` | Time limit. What was not finished is reported. |
| `-Json`, `-JsonLines` | Extra report formats with the same findings |
| `-SummaryOnly` | Print only the summary line |
| `-ExitCode` | Set the exit code below. Without it the exit code is 0. |
| `-RemediationsExitCode` | Exit code 1 for every result other than 0 (Intune Remediations) |

There is no update check: the script never connects to anything. Look at the releases page for newer indicators.

## Reading the result

| Exit code | Verdict | Meaning |
|---|---|---|
| 2 | High | Strong evidence of a possible compromise |
| 1 | Medium | Attempts, or something that a person must judge |
| 4 | Exposure | Affected or unclear version, and no other finding |
| 3 | CoverageGap | No indicators, but something was not checked. Also: a parameter problem |
| 0 | NoIndicators | No indicators, and every required source was read in full |

When more than one applies, the order is 2, 1, 4, 3, 0. **Expect 3 on a healthy server.** Few servers keep every log since
1 November, and without the database exports 0 is not possible.

- **High**: isolate the server and get help now. It is not proof on its own.
- **Medium**: check it. One Medium line is often a scan or an integration.
- **Info**: context and coverage.

The evidence type says what kind of evidence a row is: `Exposure`, `Scan`, `ExploitationAttempt`, `PostExploitation`,
`SuspiciousActivity`, `Context` or `CoverageGap`. An attempt never becomes High on its own. Every column is described in
[docs/REPORT-SCHEMA.md](docs/REPORT-SCHEMA.md).

## When there are findings

1. **Isolate the server** from the internet and from the internal network. Leave it on, so that memory is kept.
2. **Preserve before you change anything**: IIS and proxy logs, Windows event logs, EDR data, the SentItems folders, a
   database backup made now, and the oldest backups you have. The tool deletes its records, so an old backup can show more.
   Windows may still know the names of deleted files. Save them soon, because old entries are overwritten. For each drive with
   Halo data, as Administrator, written to another drive:
   ```powershell
   fsutil usn readjournal D: csv | Select-String '"[tpwhr]-[0-9a-f]{4,}\.(rxt|js|exe|ps1)"' | Set-Content E:\IR\deleted-D.txt
   ```
   It can take a few minutes. An empty file proves nothing, and not every drive keeps this journal.
3. **Contact Halo Support**, and follow your incident response plan and your notification duties.
4. **Rebuild** from a known good state. Upgrading a compromised server does not clean it.
5. **From a clean computer**, replace every secret that Halo held: API applications, agent passwords, mail accounts, the
   database account, and the credentials of every integration.
6. **Review the systems that Halo can reach**, from the first suspect request on: RMM (new scripts, jobs, agents), Microsoft
   365 and Entra ID (sign-ins, consents, new credentials on applications, mailbox rules), remote access, documentation and
   password tools, accounting, and customer environments. For an MSP that is the largest risk.
7. **SQL Server**: the Halo account should not be `sysadmin`, and `xp_cmdshell` should be off. Halo advises both.

The script does none of these steps for you, on purpose.

**The report is confidential.** It holds host names, addresses, file paths and command lines. Secrets and mail names are
removed, but the removal works on patterns: read the report before you share it. Never attach it to a public issue.

## Limitations

- **Not tested on a real Halo server.** Reading the version from file metadata is based on assumptions about Halo's files.
  When it finds nothing the answer is Unknown; use `instance.csv` then. Reading live Sysmon events was not tested
  on a server either.
- **Two of the five database queries are untested**: API applications and agent password changes. The other three ran on Halo's
  own starter database.
- **The attacker can rename everything.** The names, User-Agent and port are defaults of a public tool.
- **The tool cleans up.** Files and records may be gone, while the web logs still show the requests.
- **IIS does not log request bodies or API keys.** An API key that is used later looks like normal traffic.
- **Connections inside the server** (127.0.0.1) are left out. A tunnel program on the server can hide behind that.
- **Behind a proxy** the log has the address of the proxy, unless `X-Forwarded-For` is logged. Add the proxy logs.
- **Most process findings need auditing** that was on at the time: 4688 with command lines, Sysmon or EDR. Without it, only the
  start of Windows PowerShell with a script from a SentItems folder is logged.
- **SQL Server on another computer** is not inspected. Run the script there too, or review its logs.
- **Matching the reports folder setting** in `control_changes.csv` looks for the words report and path or folder. In
  Halo's starter database the setting is `rreportdir`, which matches. How Halo writes it in the `audit` table was not verified,
  and neither was that changes of `rallowpasswordoverride` are in that table.
- No file hashes or domains were published for this campaign, so the catalogue has none.

Supported: Windows PowerShell 5.1 and PowerShell 7, 64-bit, Windows Server 2016 and later by design. Which environments the
tests really ran in is in [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md#what-was-tested).

## Documents

[Indicators and rules](docs/IOCS.md) · [Sources](docs/SOURCES.md) · [Database exports](docs/EVIDENCE-EXPORT.md) ·
[Deployment](docs/DEPLOYMENT.md) · [Report schema](docs/REPORT-SCHEMA.md) · [Threat model and tests](docs/THREAT-MODEL.md) ·
[Changelog](CHANGELOG.md)

## Contributing and license

New indicators and false positives are welcome: [CONTRIBUTING.md](CONTRIBUTING.md). Security problems in the script itself:
[SECURITY.md](SECURITY.md).

MIT License. Parts of the log reading, coverage and reporting are adapted from
[Valystrum NemesIIS Hunt](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) (MIT, same authors). This project is not
affiliated with Halo Service Solutions. Use it only on systems that you are authorised to examine.
