# MongoBleed CVE-2025-14847: Vulnerable Asset Exposure

| Field | Value |
|---|---|
| **CVE** | CVE-2025-14847 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Draft |
| **Platform** | Splunk |
| **Data Sources** | CIM Vulnerabilities data model (accelerated) |

> **Source pack:** This query is also `S4` in [cve_2025_14847_mongobleed](../../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [mongobleed_cve_2025_14847_vulnerable_versions_mde](../mongobleed_cve_2025_14847_vulnerable_versions_mde/).

## What this shows

Lists hosts with vulnerability scanner findings for CVE-2025-14847.

Returns hosts with scanner findings for CVE-2025-14847, with first and last detection times.

## Prerequisites

- CIM `Vulnerabilities` data model, accelerated (the search uses `summariesonly=true`)

## How to use it

- Cross-reference with the internet-exposure query: internet-reachable and vulnerable is the top remediation priority

## References

- <https://jira.mongodb.org/browse/SERVER-115508>
- <https://github.com/joe-desimone/mongobleed>
