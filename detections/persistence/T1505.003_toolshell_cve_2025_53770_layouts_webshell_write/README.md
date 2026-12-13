# T1505.003 — ToolShell CVE-2025-53770: Web Shell Written to SharePoint LAYOUTS Directory

| Field | Value |
|---|---|
| **Tactic** | Persistence |
| **Technique** | T1505.003 — Server Software Component: Web Shell |
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Severity** | Dynamic: Medium–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | Sysmon Event ID 11 (FileCreate) |

> **Source pack:** This query is also `S4` in [cve_2025_53770_toolshell](../../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [T1505.003_toolshell_cve_2025_53770_layouts_webshell_write_mde](../T1505.003_toolshell_cve_2025_53770_layouts_webshell_write_mde/).

## What this detects

Detects files written to the SharePoint LAYOUTS directory that match published ToolShell web shell names, are written by w3wp.exe or a shell / LOLBin, or are new server-side scripts (.aspx, .ashx, .asmx, .asax, .svc).

Watches `...\Web Server Extensions\1[56]\TEMPLATE\LAYOUTS\` for Microsoft-published names (`spinstall*`, `spupdate`, `SpLogoutLayout`, `SP.UI.TitleView`, `queryruleaddtool`, `ClientId`), plus `debug_dev.js`, `info3.aspx`, `xxx.aspx` and `3plx.aspx`. Critical for a known name or a web / shell writer process; medium for any other new server-side script.

## Data source requirements

- Macro `sysmon`: `index=<sysmon_index> source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"`
- Macro `toolshell_layouts_file_exclusions`: tuning macro for SharePoint patch/installer writes to LAYOUTS; start with `Image="__none__"`

## Tuning notes

- SharePoint CUs legitimately write to LAYOUTS. Correlate `new_server_script_in_layouts` hits with your patch window and exclude the installer processes you see there via `toolshell_layouts_file_exclusions`.

## Response

1. Isolate the affected SharePoint server from the internet and check every farm server for a web shell drop; absence of spinstall0.aspx is not proof of no compromise
2. Rotate machine keys (Set-SPMachineKey then Update-SPMachineKey) and run iisreset on all SharePoint servers; patching alone does not stop ViewState RCE with stolen keys
3. Patch (SE KB5002768, 2019 KB5002754, 2016 KB5002760) and hunt for hands-on-keyboard follow-on (PsExec, Impacket, LSASS access, GPO changes)

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
- [MITRE ATT&CK T1505.003 — Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
