# T1190 — IIS CVE-2026-105519: Path/Query Desynchronization Attempt in IIS Logs

| Field | Value |
|---|---|
| **Tactic** | Initial Access |
| **Technique** | T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2026-105519 |
| **Severity** | Dynamic: Medium–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | IIS W3C logs (Splunk_TA_microsoft-iis) |
| **Schedule** | `*/15 * * * *`, earliest=-20m latest=now |
| **Throttle** | src, dest for 24h |

> **Source pack:** This query is also `S1` in [cve_2026_105519_iis_path_desync](../../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync.

## What this detects

Detects IIS requests carrying Microsoft's published CVE-2026-105519 markers (cookieless (x( segments, /..? traversal at the query boundary, backslash traversal, encoded traversal) used to desynchronize the authorization path from the executing handler and bypass ASP.NET Forms / URL authorization.

Markers are matched on both the logged and URL-decoded stem+query. Critical for `WebResource.axd` combined with a desync marker, or a cookieless `(x(` segment combined with any traversal; high for a cookieless segment or unencoded traversal alone; medium for encoded traversal alone. POSTs with a cookieless segment are labelled as the NemesIIS (CVE-2026-142748) shape. The status code is for triage only; no source has published which response codes mean success.

## Data source requirements

- Macro `iis_logs`: `index=<iis_index> sourcetype=ms:iis:auto` (Splunk_TA_microsoft-iis, all IIS servers)
- Macro `iis_path_desync_exclusions`: tuning macro for applications that legitimately emit matching URLs; start with `src="__none__"`

## Tuning notes

- `(x(` and `..` cannot be pre-filtered with indexed terms, so this runs a field filter over the IIS index. Keep the window short or scope `iis_logs` to internet-facing servers hosting Forms-auth / URL-authorization applications.
- Medium (encoded traversal alone) is generic path-traversal scanning; consider routing it to a dashboard and alerting on the cookieless + traversal combination.

## Response

1. Identify the targeted application and whether it uses Forms authentication or URL authorization; review what the protected handler exposes
2. Check the same server for w3wp.exe child processes and server-side script writes, and for Defender IISMemLeak / IISLeak detections
3. Install the 2026-12-10 out-of-band update and reboot (an IIS restart is not enough); also install the NemesIIS .NET Framework update
4. If compromise is suspected, replace ASP.NET machine keys and any secrets the application could read

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
