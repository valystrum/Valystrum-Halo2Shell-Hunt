# Sources

Baseline: **30 December 2026**. The incident is still moving, and Halo announced a root cause analysis, which was not published
yet on that day. Check every source again right before a release (`tools/Test-IocFreshness.ps1 -Strict` fails when that was too long ago).

## Read directly

| Source | Published | Used for |
|---|---|---|
| [Halo: checking for a Halo2Shell exploit](https://www.usehalo.com/checking-for-a-halo2shell-exploit) | 28 Dec 2026 | Fixed versions, request sequence, file names, database names and queries, port, four addresses |
| [Halo status page](https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306) (incident of 27 Dec) | 27 to 29 Dec 2026 | Timeline, confirmed exploitation of self-hosted servers, advice for every self-hosted customer |
| [Huntress: Halo2Shell](https://www.huntress.com/blog/halo2shell-halopsa) | 27 Dec, updated 28 Dec 2026 | Attack on one organisation: User-Agents, repeated ticket post, process tree |
| [CVE-2026-160777](https://www.cve.org/CVERecord?id=CVE-2026-160777), [CVE-2026-160778](https://www.cve.org/CVERecord?id=CVE-2026-160778) | 28 Dec 2026 | Affected ranges, weakness, scores (from the CVE JSON records, assigned by VulnCheck) |
| [CISA KEV catalogue](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), version 2026.12.29 | 29 Dec 2026 | Neither CVE was listed |
| Halo guides [732](https://www.usehalo.com/guides/732) (upgrade) and [2623](https://www.usehalo.com/guides/2623) (troubleshooting) | undated | Default folder, layout of an installation, where the version is shown |
| [Kim Dohyeon](https://dev.to/dohyeontech/halopsas-halo2shell-an-anonymous-ticket-a-slack-import-flag-and-system-in-25-hours-26b) | 30 Dec 2026 | Read the published code without running it: the check of the administrator key, HTTP 500 after a preview that worked, the password override setting |
| [Bitdefender](https://www.bitdefender.com/en-us/blog/businessinsights/halo2shell-managed-service-supply-chain-threat) | 28 Dec 2026 | Analysis of the published code: memory corruption in the HTML renderer. No attacks seen at its customers |
| [NCSC-NL](https://advisories.ncsc.nl/rss/advisories), NCSC-2026-0602 | 29 Dec 2026 | Only the summary in the feed. CVE-2026-160777 is exploited, no known exploitation of CVE-2026-160778 |
| [Previdian](https://blog.previdian.com/halo2shell-halopsa/), [Field Effect](https://fieldeffect.com/blog/halo2shell-could-compromise-windows-servers) | Dec 2026 | Background only |

## Not verified

- Could not be read: the NVD pages, The Hacker News, BleepingComputer and the support article of Huntress. The separate advisories
  of VulnCheck were not found.
- The public exploit was **not** opened, on purpose. What this project knows about it comes from the sources above. What rests on one
  author's reading of the code is marked research-derived in [IOCS.md](IOCS.md).
- Other security blogs were read only through a summary and are not the source of any rule on their own.

## What is confirmed, and what is not

- **Confirmed by Halo**: exploitation of some unpatched self-hosted servers; four addresses that used the tool or scanned.
- **Seen by a third party**: one attack, described by Huntress.
- **Not independently confirmed**: that CVE-2026-160778 was used in an attack. CISA's assessment of it was "none" for exploitation.
- **Not published by anyone**: file hashes or domains. This catalogue has none.

## Where sources disagree

| | | What this project does |
|---|---|---|
| Two addresses (69.8.133.250, 103.77.192.145) | Halo: scanned for the version. Huntress: sent exploit requests | Low confidence. The type of the finding follows the request, not the address |
| Products | CVE: HaloPSA. Halo: every Halo server that you host | Checks all of them |
| Start of the affected beta versions | CVE: 2.251.0. Halo: every earlier beta | A beta from 2.250.115 up to 2.251.0 is Unknown |
| When a server was at risk | Halo: public and unpatched after 08:00 UTC on 28 Dec. Others: from the publication on 27 Dec | Searches from 1 November, as Halo's queries do |
| Static names of the tool | Halo: signs to look for. Huntress: some of them not seen in attacks | High when found: Halo knows no normal use. The basis in [IOCS.md](IOCS.md) shows which are guidance |
| Rights after the attack | Some sources: SYSTEM. Halo: the tool tries | "Possibly SYSTEM" |

## Updating

Change `data/indicators.json`, set `last_verified` only for sources that you really read again, run `tools/Sync-Iocs.ps1 -Write`,
and update this page.
