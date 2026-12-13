# T1190 — MongoBleed CVE-2025-14847: Inbound Connection Burst on MongoDB Hosts (Defender)

| Field | Value |
|---|---|
| **Tactic** | Initial Access, Credential Access |
| **Technique** | T1190 — Exploit Public-Facing Application; T1212 — Exploitation for Credential Access |
| **CVE** | CVE-2025-14847 |
| **Severity** | Dynamic: High–Critical |
| **Confidence** | Medium |
| **Status** | Draft |
| **SIEM** | Microsoft Defender for Endpoint |
| **Data Sources** | Microsoft Defender for Endpoint (DeviceNetworkEvents) |
| **Schedule** | `Every 1 hour` |

> **Source pack:** This query is also `K1` in [cve_2025_14847_mongobleed](../../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [T1190_mongobleed_cve_2025_14847_connection_burst](../T1190_mongobleed_cve_2025_14847_connection_burst/).

## What this detects

KQL version of the MongoBleed connection-burst detection using host-side inbound connection telemetry from Defender for Endpoint on MongoDB servers.

Counts `InboundConnectionAccepted` events on MongoDB ports per remote IP per minute and applies the published thresholds (≥ 100 total, ≥ 500 per minute). Severity is critical above 1000 per minute or for a public remote IP.

## Data source requirements

- `DeviceNetworkEvents` table

## Tuning notes

- Defender for Endpoint does not guarantee one event per TCP connection for very high-volume flows. Validate counts with a controlled test before trusting the absolute thresholds.

## Response

1. Confirm the burst source; internal scanners and load tests are the main benign explanation
2. For a confirmed burst against a vulnerable version, assume memory disclosure: rotate DB credentials, connection strings, keys and tokens held by that instance
3. Run the leaked-credential reuse hunts for the source IP
4. Patch to the fixed version for the branch (8.2.3 / 8.0.17 / 7.0.28 / 6.0.27 / 5.0.32 / 4.4.30) or disable zlib network compression; remove any internet exposure

## References

- <https://jira.mongodb.org/browse/SERVER-115508>
- <https://github.com/joe-desimone/mongobleed>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [MITRE ATT&CK T1212 — Exploitation for Credential Access](https://attack.mitre.org/techniques/T1212/)
