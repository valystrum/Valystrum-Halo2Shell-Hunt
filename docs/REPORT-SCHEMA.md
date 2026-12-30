# Report schema

File: `Valystrum-Halo2Shell-Hunt_<HOST>_<yyyyMMdd-HHmmss>.csv` (local time), UTF-8 with BOM. `-Json` and `-JsonLines` write the
same rows to `.json` and `.jsonl`; the last line of the `.jsonl` is the summary.

## Columns

| Column | |
|---|---|
| Severity | `High`, `Medium` or `Info` |
| Check, Detail | What was found, in words |
| Host, Tool | Computer that ran the script; name of the script |
| EvidenceType | See below |
| Confidence | `High`, `Moderate` or `Low`: how well the finding fits this attack |
| RuleId | `HALO-...`, see [IOCS.md](IOCS.md). Empty for context and coverage |
| TimestampUTC | Time of the event (first request of a group; creation time of a file) |
| SourceFile, SourceLineNumber | Where to look |
| SourceIP, HttpMethod, HttpStatus | For web requests: the first one of the group |
| MatchedIndicators | What matched |
| CorrelationId | The same for all web findings of one client |
| RecommendedAction | Next step |
| ToolVersion, RunId, RunStartUTC, RunEndUTC, HuntSinceUTC, CatalogueAsOf | The same in every row |

In the CSV a value that starts with `=`, `+`, `-` or `@` gets a `'` in front, so that Excel does not run it. JSON has the
original value. Evidence of web requests is one row for each rule and client, with the number of requests in `Detail`.

## Evidence types

| | |
|---|---|
| Exposure | The version is affected, or unclear. Says nothing about an attack |
| Scan | Someone looked at the version |
| ExploitationAttempt | Requests that fit the attack. The result is unknown |
| PostExploitation | Something that is there after the attack worked |
| SuspiciousActivity | Unusual, but with normal explanations too |
| Context | Background, and sources that were read |
| CoverageGap | A source that was not read, or not in full |

Coverage rows (`Coverage: ...`) start with one of these states: `Successfully inspected`, `No relevant events`, `Not available`,
`Not configured`, `Access denied`, `Read failed`, `Incomplete`. For web logs the row has the first and last time that was read.

## Summary

One line of JSON on standard output, at most 1,000 characters:

| Field | |
|---|---|
| verdict, exitCode | `High` 2, `Medium` 1, `Exposure` 4, `CoverageGap` 3, `NoIndicators` 0 |
| high, medium, exposure, gaps | Counts. A version finding counts only as exposure |
| partial | The run stopped early: time limit, an error in a step, or interrupted |
| attempts | Number of requests in findings that are attempts or more |
| attemptsOnly | Every High and Medium finding is a scan or an attempt |
| outcomeUnknown | There were attempts, and no High finding |
| mode | `host`, `offline` or `logsOnly` |
| excludedRules | Rules left out with `-ExcludeRule`. They count as a gap |
| host, version, runId, report | `latestVersion` is always null: there is no update check |
| error | Only with a parameter problem. Nothing was checked then |

`exitCode` is the code before `-RemediationsExitCode`. In the `.jsonl` the summary also has `coverageGaps`: the names of the gaps.
