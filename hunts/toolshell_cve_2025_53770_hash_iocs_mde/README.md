# ToolShell CVE-2025-53770: File Hash IOC Retro-Hunt (Defender)

| Field | Value |
|---|---|
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | MDE Advanced Hunting |
| **Data Sources** | DeviceFileEvents; DeviceProcessEvents; DeviceImageLoadEvents |
| **Lookback** | Last 30 days |

> **Source pack:** This query is also `K4` in [cve_2025_53770_toolshell](../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [toolshell_cve_2025_53770_hash_iocs](../toolshell_cve_2025_53770_hash_iocs/).

## What this hunts for

KQL version of the ToolShell hash IOC retro-hunt across file, process and image-load events, using Microsoft's 19 published SHA-256 values.

## When to use this

- Scoping after a ToolShell detection
- Retro-hunting the 30-day Advanced Hunting window

## Prerequisites

- `DeviceProcessEvents` table
- `DeviceFileEvents` table
- `DeviceImageLoadEvents` table

## Reading the results

Any hit is critical. `Source = ImageLoad` catches `IIS_Server_dll.dll` loaded as an IIS module into w3wp.exe.

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [MITRE ATT&CK T1505.004 — Server Software Component: IIS Components](https://attack.mitre.org/techniques/T1505/004/)
