# MongoBleed CVE-2025-14847: Vulnerable MongoDB Versions (Defender Vulnerability Management)

| Field | Value |
|---|---|
| **CVE** | CVE-2025-14847 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Draft |
| **Platform** | Microsoft Defender XDR |
| **Data Sources** | DeviceTvmSoftwareInventory; DeviceTvmSoftwareVulnerabilities |

> **Source pack:** This query is also `K3` in [cve_2025_14847_mongobleed](../../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [mongobleed_cve_2025_14847_vulnerable_assets](../mongobleed_cve_2025_14847_vulnerable_assets/).

## What this shows

Combines the Defender Vulnerability Management CVE mapping with a version check against MongoDB's fixed-version table, in case the TVM mapping lags or misses a build.

Flags devices whose MongoDB version is below the fixed release for its branch (4.4.30, 5.0.32, 6.0.27, 7.0.28, 8.0.17, 8.2.3), on an EOL branch (3.6 / 4.0 / 4.2, no fix), or mapped to the CVE by TVM. Unknown version formats and branches are surfaced for manual review.

## Prerequisites

- `DeviceTvmSoftwareInventory` table
- `DeviceTvmSoftwareVulnerabilities` table

## How to use it

- Validate the `SoftwareName` values TVM uses for mongod in your tenant; `has "mongodb"` can also match client tools (shell, Compass, database tools), which are not affected

## References

- <https://jira.mongodb.org/browse/SERVER-115508>
- <https://github.com/joe-desimone/mongobleed>
