# T1190 — MongoBleed CVE-2025-14847: Connection Burst to MongoDB

| Field | Value |
|---|---|
| **Tactic** | Initial Access, Credential Access |
| **Technique** | T1190 — Exploit Public-Facing Application; T1212 — Exploitation for Credential Access |
| **CVE** | CVE-2025-14847 |
| **Severity** | Dynamic: High–Critical |
| **Confidence** | Medium |
| **Status** | Draft |
| **SIEM** | Splunk |
| **Data Sources** | CIM Network_Traffic data model (accelerated) — firewall / flow logs |
| **Schedule** | `*/10 * * * *`, earliest=-15m latest=now |
| **Throttle** | src, dest for 6h |

> **Source pack:** This query is also `S1` in [cve_2025_14847_mongobleed](../../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync. Equivalent on the other platform: [T1190_mongobleed_cve_2025_14847_connection_burst_mde](../T1190_mongobleed_cve_2025_14847_connection_burst_mde/).

## What this detects

Detects high-velocity bursts of short-lived connections to MongoDB ports from a single source, the behavioral signature of MongoBleed (CVE-2025-14847) memory-disclosure tooling, which makes thousands of pre-auth attempts to collect leaked heap memory.

Counts allowed connections to MongoDB ports per source per minute. It alerts at Varonis's published thresholds (≥ 100 total and ≥ 500 per minute), and raises to critical above GOTT Labs' 1000 per minute or for any burst from a public IP, because MongoDB should never be internet-reachable. Legitimate drivers use connection pools and rarely open hundreds of new connections per minute from one host.

## Data source requirements

- Macro `mongodb_ports`: `All_Traffic.dest_port IN (27017, 27018, 27019)`; add any custom MongoDB ports
- Macro `mongobleed_burst_exclusions`: tuning macro for legitimate high-churn clients; start with `src="__none__"`
- CIM `Network_Traffic.All_Traffic` data model, accelerated (the search uses `summariesonly=true`)

## Tuning notes

- One flow record is treated as one TCP connection; confirm your firewall logs per session.
- Traffic that never crosses a logging firewall (e.g. app servers on the same segment) is not visible.
- Triage: `bytes_in` / `bytes_out` direction differs by vendor. A large server-to-client total across thousands of tiny requests supports exploitation.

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
