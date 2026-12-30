# Halo database exports

The first stage of the attack makes an administrator API key. That is only visible in the Halo database. The script does not
connect to a database: someone who may read it makes these small CSV files, and `-HaloEvidencePath` points to the folder.

## Rules

- Use a **read-only** login, and preferably a restored copy of the database.
- Export **only the columns below**. A file with any other column is rejected as a whole, because it could hold a secret. Never
  use `SELECT *`: `NHD_IDENTITY_Application` also holds hashes of secrets and keys. Leave out `afrom` and `ato` of `audit`:
  they hold the old and new values of settings.
- No rows? Keep the file **with only the header line**. That says "looked, found nothing". A missing file is a coverage gap.
- UTF-8, delimiter `,` or `;`. Dates like `2026-12-28 09:15:00`, in **UTC**. The script cannot see a wrong time zone: check how
  your database stores its times, and convert when needed.
- Store the files as confidential, and delete them after the investigation.

The tables and columns are the ones Halo [published on 28 December 2026](https://www.usehalo.com/checking-for-a-halo2shell-exploit)
for its current version. The queries here were adapted to export less. Three of them ran on the empty HaloPSA starter database
that Halo publishes (July 2025). `api_applications` and `agent_password_resets` did **not**: that older version does not have
their columns yet. When a column does not exist, leave that file out and tell Halo Support your version.

In SQL Server Management Studio: Query Options, Results, Grid, "Include column headers", then "Save Results As".

## instance.csv

Write this one by hand, one row for each Halo instance.

```csv
version,channel,internet_exposed,export_from_utc,exported_at_utc,upgraded_at_utc
2.250.115,stable,yes,2026-11-01 00:00:00,2026-12-29 10:00:00,2026-12-28 07:00:00
```

- `version`: from `?` > About in Halo. `channel`: `stable`, `beta`, `release candidate` or `unknown`.
- `internet_exposed`: `yes`, `no` or `unknown`, for the time before the upgrade.
- `export_from_utc`: the start date that you used in the queries. `upgraded_at_utc` is optional.

## api_applications.csv

Every application, not only the new ones: the attacker can choose any name.

```sql
SELECT description, creation_date, createdby_agent_id, AgentId, apiKey1LastUseDate, apiKey2LastUseDate
FROM NHD_IDENTITY_Application;
```

An optional column `application_name` is accepted. Huntress saw the tool create an application named `HALOPSA-OP-...`. In the
starter database the name is in `DisplayName`: when your version has that column, add `DisplayName AS application_name`.

## marker_records.csv

Records with a default name of the tool. Only the name of the marker is exported, never the text of the record.

```sql
SELECT 'faults' AS source_table, faultid AS record_id, dateoccured AS record_date,
       CASE WHEN symptom LIKE '%OUTER_PRIVESC%' THEN 'OUTER_PRIVESC' WHEN symptom LIKE '%HALOPSA-OP-%' THEN 'HALOPSA-OP-'
            WHEN symptom LIKE '%RAVEN-WKHTML%' THEN 'RAVEN-WKHTML' ELSE 'RAVEN-PRIVESC' END AS marker
FROM faults
WHERE symptom LIKE '%OUTER_PRIVESC%' OR symptom LIKE '%HALOPSA-OP-%' OR symptom LIKE '%RAVEN-WKHTML%' OR symptom LIKE '%RAVEN-PRIVESC%'
UNION ALL
SELECT 'device', did, NULL, 'HALOPSA-OP-' FROM device WHERE dinvno LIKE '%HALOPSA-OP-%'
UNION ALL
SELECT 'emailstore', esid, esdateemailed,
       CASE WHEN esemailsubject LIKE '%RAVEN-WKHTML%' THEN 'RAVEN-WKHTML' ELSE 'halopsa-lab.invalid' END
FROM emailstore WHERE esemailsubject LIKE '%RAVEN-WKHTML%' OR esemailto LIKE '%halopsa-lab.invalid%'
UNION ALL
SELECT 'messagecontent', msid, NULL, 'RAVEN-WKHTML' FROM messagecontent WHERE msdesc LIKE '%RAVEN-WKHTML%'
UNION ALL
SELECT 'flowheader', fhid, NULL, 'RAVEN-WKHTML' FROM flowheader WHERE fhname LIKE '%RAVEN-WKHTML%'
UNION ALL
SELECT 'uname', unum, NULL, 'halopsa-lab.invalid' FROM uname WHERE usmtp LIKE '%halopsa-lab.invalid%';
```

## sql_custom_fields.csv

Custom fields that run SQL. The SQL text stays in the database: read it there. Halo ships some itself: the starter database has 13,
with names like `CFNinjaOneDevice` and `CFAzureLicenses`. Review those too, because their SQL can be changed.

```sql
SELECT fiid, finame FROM fieldinfo WHERE DATALENGTH(fisqllookup) > 0;
```

## agent_password_resets.csv

```sql
SELECT u.unum, n.LastPasswordReset
FROM NHD_User n JOIN uname u ON u.unum = n.unum
WHERE n.LastPasswordReset >= '20261101';
```

## control_changes.csv

```sql
SELECT adate, aunum, avalue FROM audit WHERE atablename IN ('control', 'control2') AND adate >= '20261101';
```

Halo's own query names only `control`. `control2` holds `rallowpasswordoverride`, which the tool needs for its password reset.
This project takes `avalue` for the name of the setting; the starter database has no rows to confirm that. Look at a few rows
first: when it holds values, leave the file out.

## edr_processes.csv (optional)

Process starts on the Halo server from your EDR, for when Windows did not log them.

```csv
timestamp_utc,parent_image,image,command_line,user
2026-12-28 08:48:11,C:\Halo\WebApp\api\wkhtmltoimage.exe,C:\Windows\System32\cmd.exe,cmd /c start,NT AUTHORITY\SYSTEM
```

Command lines can hold passwords. The script removes the forms it knows from its report, but your file still has them.
