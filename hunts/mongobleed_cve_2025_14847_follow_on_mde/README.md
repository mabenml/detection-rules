# MongoBleed CVE-2025-14847: Follow-on Activity from Burst Sources (Defender)

| Field | Value |
|---|---|
| **CVE** | CVE-2025-14847 |
| **Type** | Manual Threat Hunt |
| **Status** | Draft |
| **Platform** | MDE Advanced Hunting |
| **Data Sources** | DeviceNetworkEvents; DeviceLogonEvents |
| **Lookback** | Last 7 days |

> **Source pack:** This query is also `K4` in [cve_2025_14847_mongobleed](../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [mongobleed_cve_2025_14847_auth_reuse](../mongobleed_cve_2025_14847_auth_reuse/).

## What this hunts for

KQL version of the leaked-credential reuse hunt: sources that matched the burst logic over 7 days, pivoted to successful logons and to inbound connections on any non-MongoDB port across all onboarded devices.

## When to use this

- A MongoBleed connection-burst detection has fired
- Proactive check for follow-on activity after exposure of a vulnerable MongoDB instance

## Prerequisites

- `DeviceNetworkEvents` table
- `DeviceLogonEvents` table

## Reading the results

`Activities` shows logon successes (with logon type) and inbound connections to other ports from the burst source. Logon success from a burst source should be treated as likely credential reuse.

## References

- <https://jira.mongodb.org/browse/SERVER-115508>
- <https://github.com/joe-desimone/mongobleed>
- [MITRE ATT&CK T1078 — Valid Accounts](https://attack.mitre.org/techniques/T1078/)
