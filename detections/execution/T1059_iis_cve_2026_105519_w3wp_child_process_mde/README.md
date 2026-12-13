# T1059.001 — IIS CVE-2026-105519: Suspicious Child Process of IIS Worker Process (Defender)

| Field | Value |
|---|---|
| **Tactic** | Execution, Discovery |
| **Technique** | T1059.001 — Command and Scripting Interpreter: PowerShell; T1059.003 — Command and Scripting Interpreter: Windows Command Shell; T1033 — System Owner/User Discovery; T1082 — System Information Discovery; T1505.003 — Server Software Component: Web Shell |
| **CVE** | CVE-2026-105519 |
| **Severity** | Dynamic: Medium–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Microsoft Defender for Endpoint |
| **Data Sources** | Microsoft Defender for Endpoint (DeviceProcessEvents) |
| **Schedule** | `Every 24 hours` |

> **Source pack:** This query is also `K3` in [cve_2026_105519_iis_path_desync](../../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync. Equivalent on the other platform: [T1059_iis_cve_2026_105519_w3wp_child_process](../T1059_iis_cve_2026_105519_w3wp_child_process/).

## What this detects

KQL version of the w3wp.exe child-process detection, including Microsoft's 'Discovery commands from w3wp.exe' list and in-line decoding of -EncodedCommand.

Critical for machine-key, download-cradle or credential-theft strings in the raw or decoded command line; high for discovery binaries or commands; medium otherwise.

## Data source requirements

- `DeviceProcessEvents` table

## Tuning notes

- Exclude known-good w3wp.exe children by `DeviceName` and `ProcessCommandLine` after a baseline run.

## Response

1. Identify the targeted application and whether it uses Forms authentication or URL authorization; review what the protected handler exposes
2. Check the same server for w3wp.exe child processes and server-side script writes, and for Defender IISMemLeak / IISLeak detections
3. Install the 2026-12-10 out-of-band update and reboot (an IIS restart is not enough); also install the NemesIIS .NET Framework update
4. If compromise is suspected, replace ASP.NET machine keys and any secrets the application could read

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1059.003 — Command and Scripting Interpreter: Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/)
- [MITRE ATT&CK T1033 — System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/)
- [MITRE ATT&CK T1082 — System Information Discovery](https://attack.mitre.org/techniques/T1082/)
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
