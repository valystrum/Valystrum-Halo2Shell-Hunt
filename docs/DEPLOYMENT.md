# Deployment

## Access

| | Needed for |
|---|---|
| Local administrator on the web server | IIS configuration, Security log, HTTPERR logs, all processes. Without it the run continues and reports the gaps. |
| Read access to the evidence folders | `-LogPath`, `-HaloEvidencePath`, `-HaloReportsPath` |
| Write access to `-OutDir` | The reports: the only thing that is written |

The script never elevates itself. In 32-bit PowerShell it starts itself again in the 64-bit version, with the same rights. It
makes no connection of its own; a path on a file share that you give it is read over the network by Windows. RMM agents should
run it as SYSTEM. Put the reports in a folder that only administrators can read, and never in a web folder.

On a busy server use `-MaxMinutes`, or copy the logs and analyse them elsewhere with `-OfflineOnly`.

## RMM

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\Valystrum\Valystrum-Halo2Shell-Hunt.ps1 -SummaryOnly -JsonLines -ExitCode -MaxMinutes 20 -HaloReportsPath "D:\Halo\Reports" -OutDir C:\ProgramData\Valystrum\Reports
```

The output is one line of JSON of at most 1,000 characters, with the verdict and the counts first. Alert on 2 and 1, make a task for 4, and review 3.
PowerShell itself ends with 1 when a parameter has an invalid value, before the script starts: a 1 **without** a line of JSON
is a mistake in the command.

- **N-able (N-sight)** has a size limit for scripts. Put the hunt script on the server and use
  [tools/Invoke-NableHunt.ps1](../tools/Invoke-NableHunt.ps1): exit codes come back as 1001 to 1004.
- **Intune Remediations**: `-RemediationsExitCode` gives 0 or 1. Since a gap also gives 1, most servers will report 1.

## Many servers

Collect the CSV files and the `.jsonl` files beside them, then:

```powershell
.\tools\Merge-HuntReports.ps1 -Path \\fileserver\hunt-reports -OutDir C:\IR\fleet
```

This gives one table with a row for each report, and one with all findings. Without the `.jsonl` a report without findings is
"Unknown", because the gaps are only in the summary.

## Collected logs and other computers

```powershell
.\Valystrum-Halo2Shell-Hunt.ps1 -OfflineOnly -LogPath C:\Case42\iis,C:\Case42\proxy -HaloReportsPath C:\Case42\Reports -HaloEvidencePath C:\Case42\export -OutDir C:\Case42\out -Json
```

- Work on copies, and note the hash of each original.
- `.zip` and `.gz` files are read in memory and never unpacked to disk. Only `.log` files inside a `.zip` are read; the rest is
  counted in the report. An archive that expands beyond 4 GB (4 billion characters) is stopped.
- Exported Windows event logs (`.evtx`) are not read. Use an EDR export as `edr_processes.csv`, or run the script on the server.

## Proxy, load balancer and WAF logs

W3C files work when they have a `#Fields:` line. Convert anything else to a `.csv` in `-LogPath`:

```csv
timestamp,client_ip,method,path,status,query,user_agent
2026-12-28T09:47:00+01:00,203.0.113.50,POST,/api/kbarticle/vote,200,,python-requests/2.31.0
```

`query` and `user_agent` are optional. **The timestamp needs a time zone** (`Z` or `+01:00`); rows without one are skipped and
reported. IIS times are UTC, so both logs then line up. When IIS and the proxy log the same request, it counts twice.

When IIS logs the address of the proxy, `X-Forwarded-For` is used if it is in the log: the last public address, because that
is the one your own proxy added. From a public client address the header is ignored: anyone can send it.

## Indicators for other tools

```powershell
.\tools\Export-Iocs.ps1 -OutDir C:\IR\iocs
```

- **Defender for Endpoint**: a CSV with the addresses, action **Audit**. There is no option to block. Addresses change hands, and
  a block would hide the attempt from the logs.
- **STIX 2.1**, and a **CSV for a SIEM** with every rule. URL paths and the port are normal traffic on their own.
- Expired, retired and historical records are left out. `-Historical` exports only those, for old logs.
