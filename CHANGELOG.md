# Changelog

Versions follow [Semantic Versioning](https://semver.org). A version with a suffix such as `-rc.1` is a pre-release.

## [Unreleased]

## [1.0.0-rc.2] - 2026-12-30

Replace 1.0.0-rc.1 with this version and run it again: the old one can rate a successful attack too low. Still a pre-release,
because it has not run on a real Halo server yet.

### Fixed

- An attack whose template preview ended with HTTP 500 was only Medium, or missed by the read-back rule. The published tool
  expects that answer, because the renderer can crash after the code ran.

### Added

- PowerShell starts from the Windows PowerShell log (event 400), which Windows writes by default: finds a script that ran from a
  SentItems folder without any auditing.
- HALO-WEB-009: a script opens an administrator page shortly after a ticket post or vote, as the tool does to test its new key.
- Crashes of the HTML renderer (`wkhtmltoimage.exe`) after the first suspect request.
- Setting changes: `rallowpasswordoverride` is Medium. The export query now includes the table `control2`.
- `instance.csv`: says when Halo's advice applies to keep a server offline that was public and unpatched after 28 December 08:00 UTC.
- README: how to save the names of deleted files from the NTFS change journal.

## [1.0.0-rc.1] - 2026-12-30

First version. A pre-release, because it has not run on a real Halo server yet.

### Added

- Read-only hunt script for self-hosted Halo servers after CVE-2026-160777 and CVE-2026-160778, in one file without modules:
  37 rules from 52 indicator records, for web logs, files, processes, event logs, the Halo version and database exports.
- Coverage states for every source, and exit codes that never call an incomplete run a good result.
- Offline mode for collected logs (`.log`, `.gz`, `.zip`, proxy `.csv`), and a strict format for Halo database exports.
- CSV, JSON and JSON Lines reports, and a one-line summary for RMM tools.
- Tools: catalogue sync and freshness check, exports for Defender (audit only), STIX 2.1 and SIEM, merging of fleet reports, an
  N-able launcher.

### Known limits

- Tested with synthetic data on Windows 11 and Windows Server 2025, on that server with a stand-in for Halo, and on Halo's empty
  starter database of July 2025. Reading the version from the files of a real Halo installation, the queries for API applications
  and agent password changes, and live Sysmon events are untested.
  See `docs/THREAT-MODEL.md`.
