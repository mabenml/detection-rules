# T1059.001 — IIS CVE-2026-105519: Suspicious Child Process of IIS Worker Process

| Field | Value |
|---|---|
| **Tactic** | Execution, Discovery |
| **Technique** | T1059.001 — Command and Scripting Interpreter: PowerShell; T1059.003 — Command and Scripting Interpreter: Windows Command Shell; T1033 — System Owner/User Discovery; T1082 — System Information Discovery; T1505.003 — Server Software Component: Web Shell |
| **CVE** | CVE-2026-105519 |
| **Severity** | Dynamic: Medium–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | CIM Endpoint.Processes data model (accelerated) |

> **Source pack:** This query is also `S4` in [cve_2026_105519_iis_path_desync](../../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync. Equivalent on the other platform: [T1059_iis_cve_2026_105519_w3wp_child_process_mde](../T1059_iis_cve_2026_105519_w3wp_child_process_mde/).

## What this detects

Microsoft's post-exploitation hunt for this campaign: discovery commands, shells and LOLBins spawned by w3wp.exe or iisexpress.exe. Not CVE-specific; a hit means code execution inside an IIS application from any cause (this CVE, NemesIIS, a web shell).

Critical for machine-key access (`machinekey`, `validationkey`, `decryptionkey`, `autogenkeys`, `web.config`), encoded PowerShell, download cradles, or credential theft; high for discovery commands (`whoami`, `hostname`, `ipconfig`, `tasklist`, `netstat -ano`, `net user`, `route print`); medium otherwise. Microsoft: stolen machine keys "maintain access after the security update is installed".

## Data source requirements

- Macro `iis_w3wp_child_exclusions`: tuning macro for known-good w3wp.exe children; start with `dest="__none__"`
- CIM `Endpoint.Processes` data model, accelerated (the search uses `summariesonly=true`)

## Tuning notes

- Add known-good w3wp.exe children to `iis_w3wp_child_exclusions`.
- Overlaps with the ToolShell w3wp.exe child-process rule; correlate rather than double-alert.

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
