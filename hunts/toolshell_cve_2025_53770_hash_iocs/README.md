# ToolShell CVE-2025-53770: File Hash IOC Retro-Hunt

| Field | Value |
|---|---|
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | Splunk |
| **Data Sources** | Sysmon Event IDs 1, 7, 15, 29 with SHA256 hashing |
| **Lookback** | As far back as Sysmon retention allows |

> **Source pack:** This query is also `S5` in [cve_2025_53770_toolshell](../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [toolshell_cve_2025_53770_hash_iocs_mde](../toolshell_cve_2025_53770_hash_iocs_mde/).

## What this hunts for

Retro-hunt for the 19 SHA-256 values in Microsoft's 2025-07-22 ToolShell IOC table: spinstall0.aspx, web shell variants, 12 IIS_Server_dll.dll IIS-module backdoor samples, SharpHostInfo.x64.exe and xd.exe.

## When to use this

- Scoping after a ToolShell detection
- Retro-hunting any SharePoint or IIS server exposed during the exploitation window

## Prerequisites

- Macro `sysmon`: `index=<sysmon_index> source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`

## Reading the results

Any hit is critical. EventCode 7 (image load) catches `IIS_Server_dll.dll` loaded as an IIS module into w3wp.exe. Requires SHA256 in the Sysmon `<HashAlgorithms>` config, and EventCode 7 enabled.

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [MITRE ATT&CK T1505.004 — Server Software Component: IIS Components](https://attack.mitre.org/techniques/T1505/004/)
