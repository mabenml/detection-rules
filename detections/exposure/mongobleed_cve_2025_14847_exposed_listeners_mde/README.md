# MongoBleed CVE-2025-14847: Exposed MongoDB Listeners (Defender)

| Field | Value |
|---|---|
| **CVE** | CVE-2025-14847 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Draft |
| **Platform** | Microsoft Defender XDR |
| **Data Sources** | DeviceNetworkEvents; DeviceInfo |

> **Source pack:** This query is also `K2` in [cve_2025_14847_mongobleed](../../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [mongobleed_cve_2025_14847_internet_exposure](../mongobleed_cve_2025_14847_internet_exposure/).

## What this shows

MongoDB hosts that listen on all interfaces, are flagged internet-facing by Defender, or accepted connections from public IPs in the last 7 days.

Classifies each MongoDB listener as `Accepting internet connections`, `Internet-facing per Defender`, `Listening on all interfaces` or `Internal only`, with sample public sources.

## Prerequisites

- `DeviceNetworkEvents` table
- `DeviceInfo` table

## How to use it

- Prioritise the first two categories for patching or the zlib-compression workaround

## References

- <https://jira.mongodb.org/browse/SERVER-115508>
- <https://github.com/joe-desimone/mongobleed>
