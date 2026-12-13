# T1190 — IIS CVE-2026-105519: Path/Query Desynchronization Attempt in WAF / Proxy Logs

| Field | Value |
|---|---|
| **Tactic** | Initial Access |
| **Technique** | T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2026-105519 |
| **Severity** | Dynamic: Medium–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | WAF / reverse proxy / ADC logs with the raw (still-encoded) URL |

> **Source pack:** This query is also `S2` in [cve_2026_105519_iis_path_desync](../../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync.

## What this detects

Same marker logic as the IIS-log detection, run against upstream WAF / proxy logs that preserve the raw, still-encoded URL, since IIS may log the decoded path and hide the encoded markers.

An encoded marker that reaches the WAF but appears decoded in IIS is expected. The WAF `action` field (if present) shows whether the request was blocked. `webresource_axd_desync` only fires when the pre-filter already matched a desync marker.

## Data source requirements

- Macro `web_request_index`: WAF / reverse proxy / ADC logs, e.g. `index=<waf_index> sourcetype=<waf_sourcetype>`
- Macro `iis_path_desync_exclusions`: tuning macro for applications that legitimately emit matching URLs; start with `src="__none__"`

## Tuning notes

- Overlaps with the NemesIIS route-probe rule on `(x(`; correlate rather than double-alert.

## Response

1. Identify the targeted application and whether it uses Forms authentication or URL authorization; review what the protected handler exposes
2. Check the same server for w3wp.exe child processes and server-side script writes, and for Defender IISMemLeak / IISLeak detections
3. Install the 2026-12-10 out-of-band update and reboot (an IIS restart is not enough); also install the NemesIIS .NET Framework update
4. If compromise is suspected, replace ASP.NET machine keys and any secrets the application could read

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
