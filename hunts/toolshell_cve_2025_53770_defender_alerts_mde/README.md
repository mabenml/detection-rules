# ToolShell CVE-2025-53770: Defender Detections (Defender)

| Field | Value |
|---|---|
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | MDE Advanced Hunting |
| **Data Sources** | AlertInfo; AlertEvidence |
| **Lookback** | Last 7 days |

> **Source pack:** This query is also `K1` in [cve_2025_53770_toolshell](../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync.

## What this hunts for

Summarizes Defender alerts for the Microsoft-published ToolShell detection names per device: Exploit:Script/SuspSignoutReq.A, Exploit:Script/SuspSignoutReqBody.A, Trojan:Win32/HijackSharePointServer.A and Trojan:PowerShell/MachineKeyFinder.DA!amsi.

## When to use this

- Triage of Defender alerts on SharePoint servers
- Defender coverage of the web-request layer, which Defender for Endpoint does not log directly

## Prerequisites

- `AlertInfo` table
- `AlertEvidence` table

## Reading the results

Each row is a device with matching alerts, their titles and severities. `MachineKeyFinder` indicates machine-key theft: rotate keys even after patching.

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
