# IIS CVE-2026-105519: w3wp.exe Writing Server-Side Script or Config Files (Defender)

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | MDE Advanced Hunting |
| **Data Sources** | DeviceFileEvents |
| **Lookback** | Last 7 days |

> **Source pack:** This query is also `K4` in [cve_2026_105519_iis_path_desync](../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync. Equivalent on the other platform: [iis_cve_2026_105519_w3wp_script_write](../iis_cve_2026_105519_w3wp_script_write/).

## What this hunts for

KQL version of the w3wp.exe script / config write hunt.

## When to use this

- After an IIS desync detection or Defender IISMemLeak / IISLeak detection
- Proactive web shell hunting on IIS servers

## Prerequisites

- `DeviceFileEvents` table

## Reading the results

Files created, modified or renamed by w3wp.exe with server-side script or config extensions outside `Temporary ASP.NET Files`. `AppPool` identifies the application.

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
