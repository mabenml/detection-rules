# ToolShell CVE-2025-53770: Vulnerable Asset Exposure

| Field | Value |
|---|---|
| **CVE** | CVE-2025-53770 / CVE-2025-53771 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Production |
| **Platform** | Splunk |
| **Data Sources** | CIM Vulnerabilities data model (accelerated) |

> **Source pack:** This query is also `S6` in [cve_2025_53770_toolshell](../../../cve_packs/cve_2025_53770_toolshell/). Keep both copies in sync. Equivalent on the other platform: [toolshell_cve_2025_53770_vulnerable_assets_mde](../toolshell_cve_2025_53770_vulnerable_assets_mde/).

## What this shows

Lists hosts with scanner findings for CVE-2025-53770, CVE-2025-53771, CVE-2025-49704 or CVE-2025-49706.

Returns SharePoint hosts with scanner findings for the ToolShell CVEs and the original 49704 / 49706 pair.

## Prerequisites

- CIM `Vulnerabilities` data model, accelerated (the search uses `summariesonly=true`)

## How to use it

- Fixed in SharePoint SE KB5002768, 2019 KB5002754 (+ KB5002753), 2016 KB5002760 (+ KB5002759)
- After patching an exposed host, rotate machine keys and run iisreset on every SharePoint server

## References

- <https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/>
- <https://labs.eye.security/sharepoint-under-siege/>
- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53770>
