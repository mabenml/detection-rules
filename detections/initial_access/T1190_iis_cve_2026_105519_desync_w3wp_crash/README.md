# T1190 — IIS CVE-2026-105519: Desync Request Followed by w3wp.exe Crash

| Field | Value |
|---|---|
| **Tactic** | Initial Access |
| **Technique** | T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2026-105519 |
| **Severity** | Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | IIS W3C logs; Windows Application log (EventCode 1000); Windows System log (Microsoft-Windows-WAS 5009 / 5011) |

> **Source pack:** This query is also `S3` in [cve_2026_105519_iis_path_desync](../../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync.

## What this detects

Implements Microsoft's guidance to correlate suspicious requests with crash events: an exploit-shaped IIS request and a w3wp.exe Application Error or WAS worker-process failure on the same server in the same 10-minute window, the signature of the out-of-bounds read variant.

Crash sources are Application log EventCode 1000 with `Faulting application name: w3wp.exe`, and System log `Microsoft-Windows-WAS` EventCodes 5011 (fatal communication error with WAS) and 5009 (worker process terminated unexpectedly). The correlation key is the Splunk `host` short name of the IIS server.

## Data source requirements

- Macro `iis_logs`: `index=<iis_index> sourcetype=ms:iis:auto` (Splunk_TA_microsoft-iis, all IIS servers)
- Macro `wineventlog_application`: `index=<wineventlog_index> source="WinEventLog:Application"` (classic format)
- Macro `wineventlog_system`: `index=<wineventlog_index> source="WinEventLog:System"` (classic format)

## Tuning notes

- The 10-minute buckets can split a request and its crash across a bucket edge; for retro-hunting run over a longer window with `span=30m`.
- The search matches IIS events on `sourcetype=="ms:iis:auto"`; update it if your `iis_logs` macro uses a different sourcetype.

## Response

1. Identify the targeted application and whether it uses Forms authentication or URL authorization; review what the protected handler exposes
2. Check the same server for w3wp.exe child processes and server-side script writes, and for Defender IISMemLeak / IISLeak detections
3. Install the 2026-12-10 out-of-band update and reboot (an IIS restart is not enough); also install the NemesIIS .NET Framework update
4. If compromise is suspected, replace ASP.NET machine keys and any secrets the application could read

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
