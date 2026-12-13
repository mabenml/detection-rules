# MongoBleed CVE-2025-14847: Successful Authentications from Burst Sources

| Field | Value |
|---|---|
| **CVE** | CVE-2025-14847 |
| **Type** | Manual Threat Hunt |
| **Status** | Draft |
| **Platform** | Splunk |
| **Data Sources** | CIM Authentication data model; CIM Network_Traffic data model |
| **Lookback** | Last 7 days |

> **Source pack:** This query is also `S3` in [cve_2025_14847_mongobleed](../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [mongobleed_cve_2025_14847_follow_on_mde](../mongobleed_cve_2025_14847_follow_on_mde/).

## What this hunts for

Pivots from sources that matched the MongoBleed connection-burst logic in the last 7 days to successful logons anywhere in the CIM Authentication data model, to catch reuse of leaked credentials (Wiz reports leaked secrets are reused after exploitation).

## When to use this

- A MongoBleed connection-burst detection has fired
- Proactive check for credential reuse after exposure of a vulnerable MongoDB instance

## Prerequisites

- Macro `mongodb_ports`: `All_Traffic.dest_port IN (27017, 27018, 27019)`; add any custom MongoDB ports
- CIM `Authentication` data model, accelerated (the search uses `summariesonly=true`)
- CIM `Network_Traffic.All_Traffic` data model, accelerated (the search uses `summariesonly=true`)

## Reading the results

Any row is a successful authentication from an IP that also bursted against MongoDB. Reused credentials may also come from other infrastructure; this only catches reuse from the same source. The subsearch is subject to Splunk subsearch limits, and the appended `__no_burst_sources__` placeholder stops an empty subsearch from turning into an unfiltered search over all successful authentications.

## References

- <https://jira.mongodb.org/browse/SERVER-115508>
- <https://github.com/joe-desimone/mongobleed>
- [MITRE ATT&CK T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/)
