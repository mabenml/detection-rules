# ToolShell CVE-2025-53770: Vulnerable Asset Exposure (Defender Vulnerability Management)

| Field | Value |
|---|---|
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Production |
| **Platform** | Microsoft Defender XDR |
| **Data Sources** | DeviceTvmSoftwareVulnerabilities; DeviceInfo |

> **Source pack:** This query is also `K5` in [cve_2025_53770_toolshell](../../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [toolshell_cve_2025_53770_vulnerable_assets](../toolshell_cve_2025_53770_vulnerable_assets/).

## What this shows

Lists devices mapped to the ToolShell CVEs by Defender Vulnerability Management, with internet-facing status and public IP.

Returns devices with any of CVE-2025-53770 / 53771 / 49704 / 49706, their software, recommended updates, and Defender's internet-facing flag, sorted internet-facing first.

## Prerequisites

- `DeviceInfo` table
- `DeviceTvmSoftwareVulnerabilities` table

## How to use it

- Patch internet-facing servers first
- After patching an exposed host, rotate machine keys and run iisreset on every SharePoint server

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
