# T1059.001 — ToolShell CVE-2025-53770: Suspicious Child Process of IIS Worker Process

| Field | Value |
|---|---|
| **Tactic** | Execution, Persistence |
| **Technique** | T1059.001 — Command and Scripting Interpreter: PowerShell; T1059.003 — Command and Scripting Interpreter: Windows Command Shell; T1505.003 — Server Software Component: Web Shell |
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Severity** | Dynamic: High–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | CIM Endpoint.Processes data model (accelerated) |

> **Source pack:** This query is also `S3` in [cve_2025_53770_toolshell](../../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [T1059.001_toolshell_cve_2025_53770_w3wp_child_process_mde](../T1059.001_toolshell_cve_2025_53770_w3wp_child_process_mde/).

## What this detects

Detects w3wp.exe spawning shells, recon tools and LOLBins, covering the published ToolShell chain w3wp.exe -> cmd.exe -> powershell.exe -EncodedCommand and hands-on-keyboard follow-on. Not limited to SharePoint, since w3wp spawning shells is high-signal on any IIS server.

Raises to critical for the CISA-published UTF-16LE base64 of `$base64String =` (`JABiAGEAcwBlADYANABTAHQAcgBpAG4AZwAgAD0`), encoded PowerShell, `FromBase64String`, ToolShell file names, machine-key strings, LAYOUTS paths, `Set-Content`, PsExec, Mimikatz / LSASS, ngrok, and the Storm-2603 typo domain `updatemicfosoft`. `sharepoint_app_pool` shows whether the parent was a SharePoint application pool.

## Data source requirements

- Macro `toolshell_w3wp_child_exclusions`: tuning macro for known-good w3wp.exe children; start with `dest="__none__"`
- CIM `Endpoint.Processes` data model, accelerated (the search uses `summariesonly=true`)

## Tuning notes

- Add known-good w3wp.exe children to `toolshell_w3wp_child_exclusions`.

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
