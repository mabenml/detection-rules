# IIS CVE-2026-105519: w3wp.exe Writing Server-Side Script or Config Files

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | Splunk |
| **Data Sources** | Sysmon Event ID 11 (FileCreate) |
| **Lookback** | Last 7 days or the suspected compromise window |

> **Source pack:** This query is also `S5` in [cve_2026_105519_iis_path_desync](../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync. Equivalent on the other platform: [iis_cve_2026_105519_w3wp_script_write_mde](../iis_cve_2026_105519_w3wp_script_write_mde/).

## What this hunts for

Post-exploitation web shell drop: w3wp.exe writing .aspx / .ashx / .asmx / .asp / .cshtml / .config files outside Temporary ASP.NET Files (cyber-defence.io's published rule). CVE-2026-105519 itself leaves nothing on disk, but follow-on RCE commonly lands a web shell.

## When to use this

- After an IIS desync detection or Defender IISMemLeak / IISLeak detection
- Proactive web shell hunting on IIS servers

## Prerequisites

- Macro `sysmon`: `index=<sysmon_index> source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`

## Reading the results

Normal ASP.NET dynamic compilation writes only inside `Temporary ASP.NET Files`. Some CMS platforms and SharePoint legitimately write these files from w3wp.exe, so baseline per server.

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
