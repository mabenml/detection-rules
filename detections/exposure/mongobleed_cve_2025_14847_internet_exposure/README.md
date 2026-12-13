# MongoBleed CVE-2025-14847: MongoDB Reachable from the Internet

| Field | Value |
|---|---|
| **CVE** | CVE-2025-14847 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Draft |
| **Platform** | Splunk |
| **Data Sources** | CIM Network_Traffic data model (accelerated) |

> **Source pack:** This query is also `S2` in [cve_2025_14847_mongobleed](../../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [mongobleed_cve_2025_14847_exposed_listeners_mde](../mongobleed_cve_2025_14847_exposed_listeners_mde/).

## What this shows

Lists MongoDB servers that accepted connections from public IPs over the last 7 days: the instances exposed to MongoBleed's pre-auth attack surface.

Returns MongoDB servers and ports that accepted connections from non-RFC1918, non-CGNAT, non-loopback sources, with the number of distinct public sources and a sample of up to 10.

## Prerequisites

- Macro `mongodb_ports`: `All_Traffic.dest_port IN (27017, 27018, 27019)`; add any custom MongoDB ports
- CIM `Network_Traffic.All_Traffic` data model, accelerated (the search uses `summariesonly=true`)

## How to use it

- Run over 7 days
- Check patch / workaround status of these servers first (Vectra counted more than 200,000 internet-exposed instances)
- Cross-reference with the vulnerable-version queries: internet-reachable and vulnerable is the top remediation priority

## References

- <https://jira.mongodb.org/browse/SERVER-115508>
- <https://github.com/joe-desimone/mongobleed>
