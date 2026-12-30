# Changelog

Versions follow [Semantic Versioning](https://semver.org). A version with a suffix such as `-rc.1` is a pre-release.

## [Unreleased]

## [1.0.0-rc.1] - not released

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
