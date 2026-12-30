# Indicators and rules

<!-- Generated from data/indicators.json by tools/Sync-Iocs.ps1 -Write. Do not edit by hand. -->

Addresses are defanged here. The basis says where a record comes from:

- **vendor-observed**: Halo saw it in attacks. **third-party-observed**: a security company saw it in an attack.
- **vendor-guidance**: Halo publishes it as something to check for. It describes the public tool, not necessarily an attack.
- **research-derived**: from analysis of the published exploit by others, or from the CVE record.
- **behavioural**: general suspicious behaviour, chosen by this project. Not specific to this campaign.

Every default name of the tool can be changed by the attacker. No source has published file hashes or domains.
Limitations of each check are in the README; where sources disagree is in [SOURCES.md](SOURCES.md).

## Requests (web logs)

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-WEB-001 | H2S-0007 | `/attachments/sentitems/` | Request for a file in a SentItems folder: the tool reads its output back | vendor-guidance, Moderate | Halo: normal use does not request this path. A client can request any path, so the request alone does not show that a file was there. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-WEB-005 | H2S-0008 | `api/emailtemplate/preview` | POST to the template preview from a client that is not a browser: the step that runs the files | vendor-guidance, Low | Administrators preview templates in a browser. A browser User-Agent can be copied. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-WEB-004 | H2S-0009 | `api/tickets` | Several accepted ticket posts within a minute from a client that is not a browser | vendor-guidance, Low | Normal for the portal and for integrations. Info on its own. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) [3](https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306) | 2026-12-30 |
| HALO-WEB-004 | H2S-0010 | `api/emailstore` | Two or more posts to the stored email endpoint from a client that is not a browser | vendor-guidance, Low | Normal for an integration that sends email through the API. Info on its own. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-WEB-007 | H2S-0011 | `api/kbarticle/vote` | POST to the anonymous knowledge base vote endpoint from a client that is not a browser | vendor-guidance, Low | Portal visitors vote on articles in a browser. No source reports attacks through this endpoint. | [Halo status page](https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306) 2026-12-28 [2](https://www.cve.org/CVERecord?id=CVE-2026-160778) [3](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-WEB-006 | H2S-0012 | `includeallwarnings=true` | POST /api/Tickets followed within seconds by POST /api/Tickets?includeallwarnings=true from one address | third-party-observed, Low | Huntress calls it a possible pattern. An integration may use the same parameter. | [Huntress](https://www.huntress.com/blog/halo2shell-halopsa) 2026-12-28 | 2026-12-30 |
| HALO-WEB-008 | H2S-0013 | `_importtype` | Slack import flag of the exploit in a logged URL (normally in the body, which IIS does not log) | research-derived, Moderate | The Slack integration uses the same flag. | [CVE record (VulnCheck)](https://www.cve.org/CVERecord?id=CVE-2026-160777) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-WEB-008 | H2S-0014 | `extra_actions` | Nested action field of the exploit in a logged URL | research-derived, Moderate | Only visible when a proxy or WAF writes it into the URL field. | [CVE record (VulnCheck)](https://www.cve.org/CVERecord?id=CVE-2026-160777) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-WEB-008 | H2S-0015 | `sqllookup` | SQL lookup field of the exploit in a logged URL | research-derived, Moderate | Only visible when a proxy or WAF writes it into the URL field. | [CVE record (VulnCheck)](https://www.cve.org/CVERecord?id=CVE-2026-160777) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-WEB-009 | H2S-0053 | `api/setuptabgroup` | GET by a script, shortly after a ticket post or vote of the same client. The tool checks its new administrator key this way. The evidence is stronger when the server allowed it | research-derived, Low | An integration with administrator rights that also creates tickets. From a reading of the published code by one author. | [Kim Dohyeon](https://dev.to/dohyeontech/halopsas-halo2shell-an-anonymous-ticket-a-slack-import-flag-and-system-in-25-hours-26b) 2026-12-30 | 2026-12-30 |

## Correlation

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-CORR-001 | H2S-0016 | Two or more ticket posts (or a knowledge base vote), then two or more stored emails, then a template preview, from one client in the correlation window | The three requests the tool cannot skip, in order. High when every step was accepted and no client was a browser, else Medium. A preview that ended with HTTP 500 counts as accepted: the renderer can crash after the code ran | vendor-guidance, Moderate | An integration that creates tickets, sends emails and renders previews. Compare the client with the integrations you know. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://dev.to/dohyeontech/halopsas-halo2shell-an-anonymous-ticket-a-slack-import-flag-and-system-in-25-hours-26b) | 2026-12-30 |
| HALO-CORR-002 | H2S-0017 | A template preview that was accepted or ended with HTTP 500, and an accepted read of a tool-named SentItems file, from one client in the correlation window | The preview step and the read-back of its output | vendor-guidance, High | None known. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://dev.to/dohyeontech/halopsas-halo2shell-an-anonymous-ticket-a-slack-import-flag-and-system-in-25-hours-26b) | 2026-12-30 |
| HALO-CORR-003 | H2S-0018 | A service, task, local account, administrator, password or setting changed, or the HTML renderer crashed, after the first suspect request | Change on the host or in Halo after the first suspect request | vendor-guidance, Low | Patching and response work after the attack makes the same changes, and bad HTML can crash the renderer. Timing is not proof of cause. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.bitdefender.com/en-us/blog/businessinsights/halo2shell-managed-service-supply-chain-threat) [3](https://dev.to/dohyeontech/halopsas-halo2shell-an-anonymous-ticket-a-slack-import-flag-and-system-in-25-hours-26b) | 2026-12-30 |

## Tool fingerprints

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-WEB-002 | H2S-0005 | `Halo2Shell` | Default User-Agent of the public tool (Halo2Shell/1.0, Halo2Shell-probe/1.0) | vendor-observed, High | An authorised scanner can send it. The user of the tool can change it. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-WEB-002 | H2S-0006 | `halo-fp` | Fingerprinting User-Agent Mozilla/5.0 (halo-fp) seen in the attack on one organization | third-party-observed, Moderate | Reported by one source. | [Huntress](https://www.huntress.com/blog/halo2shell-halopsa) 2026-12-28 | 2026-12-30 |

## Addresses: exploitation

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-WEB-003 | H2S-0001 | `213.218.161[.]200` | Sent the tool's requests to many Halo addresses on 28 December 2026 | vendor-observed, Moderate | Addresses change hands. A match is a lead, and no match clears nothing (Halo). | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30, expires 2027-03-28 |
| HALO-WEB-003 | H2S-0002 | `95.139.171[.]96` | Sent the tool's requests to several Halo addresses on 28 December 2026 | vendor-observed, Moderate | Addresses change hands. A match is a lead, and no match clears nothing (Halo). | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30, expires 2027-03-28 |

## Addresses: scanning

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-WEB-003 | H2S-0003 | `69.8.133[.]250` | Version scan of GET /api/InstanceInfo (Halo); exploit requests against one organization (Huntress) | vendor-observed, Low | Addresses change hands. A match is a lead, and no match clears nothing (Halo). Halo and Huntress describe its role differently. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30, expires 2027-03-28 |
| HALO-WEB-003 | H2S-0004 | `103.77.192[.]145` | Version scan of GET /api/InstanceInfo (Halo); exploit requests against one organization (Huntress) | vendor-observed, Low | Addresses change hands. A match is a lead, and no match clears nothing (Halo). Halo and Huntress describe its role differently. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30, expires 2027-03-28 |

## Files

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-FILE-001 | H2S-0019 | `[tp]-[0-9a-f]{4,}\.rxt` | Text file the tool reads back over the web | vendor-guidance, High | None known for these names in a SentItems folder. Copies made for an investigation match too. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-FILE-001 | H2S-0020 | `w-[0-9a-f]{4,}\.js` | Script staged by the tool | vendor-guidance, High | None known for these names in a SentItems folder. Copies made for an investigation match too. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-FILE-001 | H2S-0021 | `h-[0-9a-f]{4,}\.exe` | Helper program staged by the tool | vendor-guidance, High | None known for these names in a SentItems folder. Copies made for an investigation match too. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-FILE-001 | H2S-0022 | `r-[0-9a-f]{4,}\.ps1` | PowerShell runner staged by the tool | vendor-guidance, High | None known for these names in a SentItems folder. Copies made for an investigation match too. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-FILE-002 | H2S-0023 | `X-Raven-Child-Config` | Response header added by the web.config the tool writes into a SentItems folder | vendor-guidance, High | None known. A web.config in a SentItems folder without this header is Medium. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-FILE-003 | H2S-0024 | A file in a SentItems folder with an executable, script or configuration extension that is not a tool name | Unexpected file type among sent email attachments | vendor-guidance, Low | An agent can have emailed such a file. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-FILE-004 | H2S-0025 | A classic ASP, ASP.NET or PHP page created or changed in a Halo web folder inside the hunt window | Halo is an ASP.NET Core application and does not need these pages | behavioural, Low | Another application in the same folder. | [Valystrum engineering heuristic](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) 2026-12-29 | 2026-12-29 |
| HALO-FILE-005 | H2S-0026 | SHA-256 match with -PrivateIocFile | Your own indicator. No source has published hashes for this campaign | behavioural, High | Depends on your list. | [Valystrum engineering heuristic](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) 2026-12-29 | 2026-12-29 |

## Processes

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-PROC-001 | H2S-0027 | A program or script run from an Attachments\SentItems folder | Execution from the folder the tool stages its files in. High when it ran from there, Medium when a command line only names a tool file | vendor-guidance, High | A command typed during an investigation can name the file: Medium for that reason. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-PROC-002 | H2S-0028 | wkhtmltoimage.exe starts a program other than conhost.exe or WerFault.exe | The HTML renderer starts a command | research-derived, High | None known: the renderer does not start programs. | [Huntress](https://www.huntress.com/blog/halo2shell-halopsa) 2026-12-28 [2](https://www.usehalo.com/checking-for-a-halo2shell-exploit) | 2026-12-30 |
| HALO-PROC-003 | H2S-0029 | w3wp.exe or a Halo program starts a shell, a script host or an unknown program | Command started by the web worker. High for a Halo application pool, else Medium | vendor-guidance, Moderate | Another site on the server can start commands on purpose. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-PROC-004 | H2S-0030 | h-&lt;hex>.exe runs, or starts another program | Reverse shell helper (h-&lt;hex>.exe --reverse &lt;host> &lt;port>) | research-derived, High | None known. | [Huntress](https://www.huntress.com/blog/halo2shell-halopsa) 2026-12-28 [2](https://www.usehalo.com/checking-for-a-halo2shell-exploit) | 2026-12-30 |
| HALO-PROC-005 | H2S-0031 | sqlservr.exe starts a shell | Command started by the database engine. Halo advises keeping xp_cmdshell off | behavioural, Moderate | Jobs that use xp_cmdshell on purpose. | [Halo status page](https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306) 2026-12-28 | 2026-12-30 |
| HALO-PS-001 | H2S-0032 | PowerShell script block from, or naming, a tool script in a SentItems folder | The tool runner in the PowerShell script block log. High when the script ran from the folder, Medium when a command only names it | vendor-guidance, High | A command typed during an investigation can name the file: Medium for that reason. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |

## Network

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-NET-001 | H2S-0033 | `4444` | Outbound connection to TCP 4444, the default port of the reverse shell. High when a web, renderer, database or tool process made it, else Medium | vendor-guidance, Low | Some legitimate software uses this port. The user of the tool can change it. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-NET-002 | H2S-0034 | Connection between this server and a listed address (HALO-WEB-003) outside the web logs | Connection from this server to a listed address | behavioural, Low | Addresses change hands. A match is a lead, and no match clears nothing (Halo). | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |

## Changes on the host

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-DEF-001 | H2S-0035 | Microsoft Defender detection in a Halo folder or in a process of the web worker or renderer | Defender detection tied to Halo | behavioural, Moderate | An infected attachment that a customer sent to the service desk. | [Valystrum engineering heuristic](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) 2026-12-29 | 2026-12-29 |
| HALO-DEF-002 | H2S-0036 | Defender real-time protection switched off, or an exclusion added | Defender protection reduced | behavioural, Low | Normal administration, or another antivirus being installed. | [Valystrum engineering heuristic](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) 2026-12-29 | 2026-12-29 |
| HALO-HOST-001 | H2S-0037 | A new service or scheduled task that runs from a SentItems, Temp or Public folder, or with an encoded command | Persistence from an unusual place | behavioural, Moderate | Some installers and management tools. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-HOST-002 | H2S-0038 | The Security, System or another event log was cleared | Event log cleared | behavioural, Low | Administration. Events from before that moment are gone. | [Valystrum engineering heuristic](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) 2026-12-29 | 2026-12-29 |
| HALO-SQL-001 | H2S-0039 | SQL Server reports that xp_cmdshell was changed from 0 to 1 | xp_cmdshell switched on | behavioural, Moderate | A database administrator can do this on purpose. Halo advises keeping it off. | [Halo status page](https://status.haloservicesolutions.com/pages/incident/63ef45da7ee94905308a1a4a/6b318584f2a4d403d2308306) 2026-12-28 | 2026-12-30 |

## Halo database (evidence exports)

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-DB-001 | H2S-0040 | `HALOPSA operator temporary API key` | Default description of the administrator API application the tool creates | vendor-guidance, High | None known: Halo says any row is a sign that the tool ran. The user of the tool can change every name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-DB-002 | H2S-0041 | An API application created inside the hunt window | New API application: check that an administrator created it | vendor-guidance, Low | New integrations. Compare with your change records. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-003 | H2S-0042 | `HALOPSA-OP-` | Default prefix of asset inventory numbers, and of the API application name (Huntress) | vendor-guidance, High | None known: Halo says any row is a sign that the tool ran. The user of the tool can change every name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.huntress.com/blog/halo2shell-halopsa) | 2026-12-30 |
| HALO-DB-003 | H2S-0043 | `HALOPSA_OP_SQL` | Default name of the custom field the tool creates | vendor-guidance, High | None known: Halo says any row is a sign that the tool ran. The user of the tool can change every name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-003 | H2S-0044 | `RAVEN-WKHTML` | Default prefix of stored emails, templates and workflows | vendor-guidance, High | None known: Halo says any row is a sign that the tool ran. The user of the tool can change every name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-003 | H2S-0045 | `RAVEN-PRIVESC` | Marker text in ticket summaries | vendor-guidance, High | None known: Halo says any row is a sign that the tool ran. The user of the tool can change every name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-003 | H2S-0046 | `OUTER_PRIVESC` | Marker text in ticket summaries (===OUTER_PRIVESC_DONE===) | vendor-guidance, High | None known: Halo says any row is a sign that the tool ran. The user of the tool can change every name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-003 | H2S-0047 | `halopsa-lab.invalid` | Domain of the email addresses the tool uses (raven-&lt;hex>@halopsa-lab.invalid) | vendor-guidance, High | None known: Halo says any row is a sign that the tool ran. The user of the tool can change every name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-004 | H2S-0048 | A custom field that runs SQL | Custom field with a SQL lookup: check that it is yours | vendor-guidance, Low | Many instances use them. Info unless the name is a tool name. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-005 | H2S-0049 | An agent password changed inside the hunt window | Agent password change: check that the agent made it | vendor-guidance, Low | Normal password changes. Info on its own. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 | 2026-12-30 |
| HALO-DB-006 | H2S-0050 | A system setting changed inside the hunt window. Medium when the setting looks like the reports folder or is rallowpasswordoverride | Setting change: check that a person made it | vendor-guidance, Low | Normal administration. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://dev.to/dohyeontech/halopsas-halo2shell-an-anonymous-ticket-a-slack-import-flag-and-system-in-25-hours-26b) | 2026-12-30 |

## Version

| Rule | ID | Indicator or condition | Meaning | Basis, confidence | False positives | Source | Verified |
|---|---|---|---|---|---|---|---|
| HALO-VER-001 | H2S-0051 | Halo version below 2.250.115, or from 2.251.0 and below 2.264.9 | Installed version is affected | vendor-guidance, High | File metadata can differ from the running version. Check the About window in Halo. | [Halo](https://www.usehalo.com/checking-for-a-halo2shell-exploit) 2026-12-28 [2](https://www.cve.org/CVERecord?id=CVE-2026-160777) [3](https://www.cve.org/CVERecord?id=CVE-2026-160778) | 2026-12-30 |
| HALO-VER-002 | H2S-0052 | A Halo worker process started before the installed files were changed | The running version can be older than the installed one | behavioural, Low | Files changed without an upgrade. | [Valystrum engineering heuristic](https://github.com/valystrum/Valystrum-NemesIIS-Hunt) 2026-12-29 | 2026-12-29 |
