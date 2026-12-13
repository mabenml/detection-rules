# T1190 — MongoBleed CVE-2025-14847: High-Velocity Connections Without Client Metadata (mongod logs)

| Field | Value |
|---|---|
| **Tactic** | Initial Access, Credential Access |
| **Technique** | T1190 — Exploit Public-Facing Application; T1212 — Exploitation for Credential Access |
| **CVE** | CVE-2025-14847 |
| **Severity** | Dynamic: High–Critical |
| **Confidence** | High |
| **Status** | Draft |
| **SIEM** | Splunk |
| **Data Sources** | mongod structured JSON logs (MongoDB 4.4+) |

> **Source pack:** This query is also `A1` in [cve_2025_14847_mongobleed](../../../cve_packs/cve_2025_14847_mongobleed/). Keep both copies in sync.

## What this detects

The most specific published MongoBleed detection: per source IP, compares mongod 'Connection accepted' (id 22943) and 'client metadata' (id 51800) events. Exploit tools skip the driver handshake, so the metadata ratio collapses toward zero while connection velocity spikes. Not deployable until mongod logs are onboarded.

Counts `Connection accepted` (id 22943) and `client metadata` (id 51800) per source per minute. It fires when a source makes ≥ 100 connections with a metadata ratio below 0.1 and a peak of ≥ 500 per minute (Varonis / GOTT Labs). Matching is on the numeric `id`, not the `msg` text, because published samples disagree on the msg string.

## Data source requirements

- Macro `mongod_logs`: `index=<mongo_index> sourcetype=<mongod JSON sourcetype>`

## Tuning notes

- **Not deployable yet:** mongod logs are not ingested into Splunk. Onboarding them is the single biggest detection improvement for this CVE.
- Field paths (`id`, `attr.remote`, `attr.doc.driver.name`) come from published log samples; `spath` makes the search work whether or not JSON is auto-extracted.
- Supporting low-fidelity signal (debug verbosity only): `InvalidBSON` errors with ids 22632, 23074, 21963, 51803.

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
