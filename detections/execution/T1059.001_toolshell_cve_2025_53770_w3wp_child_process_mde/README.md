# T1059.001 — ToolShell CVE-2025-53770: w3wp.exe Spawning Shells with Encoded Command Decode (Defender)

| Field | Value |
|---|---|
| **Tactic** | Execution, Persistence |
| **Technique** | T1059.001 — Command and Scripting Interpreter: PowerShell; T1059.003 — Command and Scripting Interpreter: Windows Command Shell; T1505.003 — Server Software Component: Web Shell |
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Severity** | Dynamic: Medium–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Microsoft Defender for Endpoint |
| **Data Sources** | Microsoft Defender for Endpoint (DeviceProcessEvents) |
| **Schedule** | `Every 24 hours` |

> **Source pack:** This query is also `K2` in [cve_2025_53770_toolshell](../../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [T1059.001_toolshell_cve_2025_53770_w3wp_child_process](../T1059.001_toolshell_cve_2025_53770_w3wp_child_process/).

## What this detects

Based on Microsoft's 'Post-exploitation PowerShell dropping web shell' hunt: w3wp.exe spawning shells and LOLBins, with in-line decoding of -EncodedCommand so ToolShell terms and LAYOUTS paths are matched inside encoded payloads.

Decodes `-EncodedCommand` blobs in-line and checks both the raw and decoded command line. Critical for ToolShell terms (`spinstall`, `spupdate`, `MachineKey`, `ValidationKey`, …) or a LAYOUTS path; high for any encoded command or `FromBase64String`, `Set-Content`, PsExec, `sekurlsa`, `lsass`; medium otherwise. Two changes from Microsoft's original query: explicit parentheses (the original's `and`/`or` precedence only applied the path condition to `ClientId`), and `cmd.exe` is not required as the direct child.

## Data source requirements

- `DeviceProcessEvents` table

## Tuning notes

- Exclude known-good w3wp.exe children by `DeviceName` and `ProcessCommandLine` after a baseline run.

## Response

1. Isolate the affected SharePoint server from the internet and check every farm server for a web shell drop; absence of spinstall0.aspx is not proof of no compromise
2. Rotate machine keys (Set-SPMachineKey then Update-SPMachineKey) and run iisreset on all SharePoint servers; patching alone does not stop ViewState RCE with stolen keys
3. Patch (SE KB5002768, 2019 KB5002754, 2016 KB5002760) and hunt for hands-on-keyboard follow-on (PsExec, Impacket, LSASS access, GPO changes)

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
- [MITRE ATT&CK T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1059.003 — Command and Scripting Interpreter: Windows Command Shell](https://attack.mitre.org/techniques/T1059/003/)
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
