# T1505.003 — ToolShell CVE-2025-53770: Web Shell Written to SharePoint LAYOUTS Directory (Defender)

| Field | Value |
|---|---|
| **Tactic** | Persistence |
| **Technique** | T1505.003 — Server Software Component: Web Shell |
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Severity** | Dynamic: Medium–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Microsoft Defender for Endpoint |
| **Data Sources** | Microsoft Defender for Endpoint (DeviceFileEvents) |
| **Schedule** | `Every 24 hours` |

> **Source pack:** This query is also `K3` in [cve_2025_53770_toolshell](../../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [T1505.003_toolshell_cve_2025_53770_layouts_webshell_write](../T1505.003_toolshell_cve_2025_53770_layouts_webshell_write/).

## What this detects

KQL version of the LAYOUTS web shell detection: files created, modified or renamed in the SharePoint LAYOUTS directory that match ToolShell names, are written by w3wp.exe or a shell / LOLBin, or are new server-side scripts.

Critical for a known ToolShell file name or a web / shell writer process; medium for any other new server-side script in LAYOUTS.

## Data source requirements

- `DeviceFileEvents` table

## Tuning notes

- Exclude SharePoint patch / installer writers observed in your CU windows (see the commented line in the query).

## Response

1. Isolate the affected SharePoint server from the internet and check every farm server for a web shell drop; absence of spinstall0.aspx is not proof of no compromise
2. Rotate machine keys (Set-SPMachineKey then Update-SPMachineKey) and run iisreset on all SharePoint servers; patching alone does not stop ViewState RCE with stolen keys
3. Patch (SE KB5002768, 2019 KB5002754, 2016 KB5002760) and hunt for hands-on-keyboard follow-on (PsExec, Impacket, LSASS access, GPO changes)

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
