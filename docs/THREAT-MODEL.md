# Threat model and tests

The script runs with high rights on a server that may be under the control of an attacker, and reads files that the attacker
can write. These are the risks and what was done about them.

| Risk | Measure |
|---|---|
| Text in a log, file or export runs as code | Nothing is evaluated: no `Invoke-Expression`, no script blocks from text. A test keeps a list of the only commands that the script may call |
| Text in the report runs in Excel or a terminal | Formula guard in the CSV; control characters are removed from every value |
| Secrets end up in the report | Only the names of query parameters are kept; known forms of secrets are removed from every value, on screen too; the Halo settings file is never opened; exports with extra columns are rejected |
| Huge or hostile input stops the hunt | Streaming; limits for line length, archive size, entries, files, folder depth and findings; bounded patterns; `-MaxMinutes`. Reaching a limit is reported |
| A link leads the script out of the folder | Junctions and symbolic links are not followed, and are reported |
| Evidence is changed | Files are opened for reading and shared; `-OutDir` may not be inside the evidence. Windows can update the "last accessed" time |
| A check that did not run looks like a good result | Every source has a coverage state. Errors, limits and exclusions are gaps, and a gap never gives exit code 0 |
| A changed copy of the script | Checksum and build attestation with each release |

**What it cannot protect against**: an attacker with SYSTEM rights can change logs, files and the answers of Windows itself. A
result from a compromised server is a lead. For certainty, analyse copies on a clean computer and compare with old backups.
Redaction works on patterns, and an unknown form of secret can pass.

## What was tested

Last local run: 30 December 2026, version 1.0.0-rc.2. The CI row is about 1.0.0-rc.1.

| | |
|---|---|
| Pester on Windows 11, Windows PowerShell 5.1.26100 and PowerShell 7.7.1 | 165 passed on each, 0 failed, 0 skipped |
| PSScriptAnalyzer (with the 5.1 profiles of Server 2016 and 2019) and InjectionHunter | No errors. Three warnings about parameters that are used by name, and reviewed false positives |
| Host mode on Windows 11, **not elevated**, without IIS and Halo | Run: it ends, reports its gaps, and finds running processes by their command line |
| Pester on Windows Server 2025, Windows PowerShell 5.1 | 165 passed, 0 failed, 0 skipped |
| Host mode on a clean Windows Server 2025 with IIS, elevated | No High or Medium finding |
| The same server with a stand-in for Halo, elevated, as SYSTEM, and started from 32-bit PowerShell | Everything that was placed was found |
| Server state before and after a run: services, audit policy, firewall rules, users, tasks, IIS configuration, Halo files | No change in five of six runs. In the other one the services and firewall rules differed: Microsoft Edge updated itself at that moment, and the log shows its installer replacing the firewall rule. The difference in services was not traced, and did not come back in two repeats |
| Pester on Windows Server 2022 and 2025 in the CI workflow, Windows PowerShell 5.1 and PowerShell 7 | 159 passed on each, 0 failed, 0 skipped |
| The export queries on the empty HaloPSA starter database that Halo publishes (backup of July 2025), SQL Server 2025 Express | Three of five run: `marker_records`, `sql_custom_fields` and `control_changes` (before the table `control2` was added to it). No false alarm on the untouched database; with markers placed in every table of the query, all were found |
| The queries for `api_applications` and `agent_password_resets` | **Not tested**: that older database does not have the columns yet |
| Windows Server 2025, live events: a harmless script started from a SentItems folder and then deleted, and a stand-in for the renderer that crashes itself | Both found, events 400 and 1000. The deleted script was still in the NTFS change journal |
| Live SQL Server events: `xp_cmdshell` switched on, and `cmd.exe` started by SQL Server | Both found |
| A real Halo server, a Halo database of the current version or with real use, live Sysmon events | **Not tested** |

The stand-in was an IIS site with the documented folder layout and dummy files, a library with the product name HaloPSA and an
affected version number, a page and a renamed `cmd.exe` that started harmless commands, a service that never ran, a local
account, a connection to port 4444 on the server itself, and the synthetic log of the test suite. It shows that live IIS,
4688, 5156, service and account events are read. It says nothing about how real Halo files look.

All test data is synthetic. No exploit was obtained, read or run. The tests check the rules against the published
descriptions of the attack, not against a real attack.
