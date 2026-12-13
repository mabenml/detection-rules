# MongoBleed CVE-2025-14847: Detection Pack

| Field | Value |
|---|---|
| **CVE** | CVE-2025-14847 |
| **Product** | MongoDB Server (self-managed) |
| **Status** | Draft |
| **Platforms** | Splunk, Microsoft Defender XDR |
| **Queries** | 4 Splunk, 4 KQL, 1 appendix (not yet deployable) |
| **CISA KEV** | Added 2025-12-29 |

## Summary

MongoDB mishandles the length field in zlib-compressed wire-protocol messages (`OP_COMPRESSED`, opCode 2012). An attacker declares an `uncompressedSize` larger than the real decompressed data. `mongod` allocates a buffer of the declared size and returns uninitialized heap memory, which can contain credentials, session tokens, keys or other customers' data.

- The flaw is **pre-authentication** and reachable on the network port (default 27017).
- Only network message compression with the **zlib** compressor is affected. WiredTiger on-disk compression is not.
- A public exploit is available (`joe-desimone/mongobleed`).

### Exploitation pattern these queries are built around

- Each leak attempt returns a small, non-deterministic chunk of memory, so tools make thousands of attempts. The result is a **burst of short-lived connections from one source**. Varonis reports tens of thousands per minute; GOTT Labs reports "thousands".
- Exploit connections skip the normal driver handshake. `mongod` logs "Connection accepted" (id 22943) with **no "client metadata"** (id 51800). This is the strongest published host-log signal (Appendix A).
- Post-exploitation, leaked secrets are reused elsewhere (Wiz).

### Published thresholds (per source IP)

| Source | Threshold |
|---|---|
| Varonis | ≥ 100 total connections, < 10% metadata presence, ≥ 500 connections/minute |
| GOTT Labs | ≥ 100 connections AND metadata ratio < 0.1 AND velocity > 1000 connections/minute |
| ET Pro Suricata sid 2066501 | 10 unauthenticated `OP_COMPRESSED` (zlib) messages per source in 120 s |

## Affected and fixed versions

| Affected | Fixed |
|---|---|
| 8.2.0 – 8.2.2 | 8.2.3 |
| 8.0.0 – 8.0.16 | 8.0.17 |
| 7.0.0 – 7.0.27 | 7.0.28 |
| 6.0.0 – 6.0.26 | 6.0.27 |
| 5.0.0 – 5.0.31 | 5.0.32 |
| 4.4.0 – 4.4.29 | 4.4.30 |
| 3.6 / 4.0 / 4.2 | All versions vulnerable, EOL, no fix |

The Jira ticket lists 7.0.26 as the top of the 7.0 range, but the 7.0.28 release notes carry the fix, so 7.0.27 is treated as vulnerable. MongoDB Atlas was patched by MongoDB; self-managed deployments are the exposure.

**Workaround if you cannot patch:** Start `mongod` / `mongos` with `net.compression.compressors` (or `--networkMessageCompressors`) set to a list that **omits zlib**, e.g. `snappy,zstd` or `disabled`. MongoDB Server should never be reachable from the internet.

## Telemetry and gaps

- **mongod logs are not ingested into Splunk.** The metadata-ratio detection is the most specific signal, so it is kept as Appendix A (`A1`), ready for when those logs are onboarded. Onboarding them is the single biggest detection improvement for this CVE.
- **Splunk network telemetry** comes from the CIM `Network_Traffic` data model (firewall / flow logs). It counts connections but can't see the wire protocol, so detection is behavioral (connection-burst shape), not payload-based. This also works for TLS-wrapped MongoDB.
  - One flow record is treated as one TCP connection. That holds for firewalls that log per session; check your firewall's logging mode.
  - Traffic that never crosses a logging firewall, such as app servers on the same segment as the database, is not visible.
- **Defender for Endpoint** covers MongoDB hosts through `DeviceNetworkEvents`, which gives host-side inbound connection telemetry. **Caveat:** MDE does not guarantee one event per TCP connection for very high-volume flows. Validate the counts with a controlled test before trusting absolute thresholds; the defaults are the published values.

## Prerequisites

| Macro | Example definition | Notes |
|---|---|---|
| `mongodb_ports` | `All_Traffic.dest_port IN (27017, 27018, 27019)` | MongoDB defaults (mongod/mongos, shardsvr, configsvr). Add custom ports. |
| `mongobleed_burst_exclusions` | `src="__none__"` | Legitimate high-churn clients (app tiers without connection pooling, monitoring). |
| `mongod_logs` | `index=<mongo_index> sourcetype=<mongod JSON sourcetype>` | Appendix A only. |

The Splunk tstats searches use `summariesonly=true`, so `Network_Traffic`, `Authentication` and `Vulnerabilities` must be accelerated.

## Queries

Every query here also has a standalone copy in `detections/` or `hunts/` (see `standalone:` in [`pack.yml`](pack.yml)). **Update both copies** when changing a query.

| ID | Title | Platform | Type | Severity | Schedule | File |
|---|---|---|---|---|---|---|
| S1 | MongoBleed-style connection burst to MongoDB | Splunk | Detection | High–Critical | `*/10 * * * *`, -15m, throttle src+dest 6h | [`splunk/s1_connection_burst.spl`](splunk/s1_connection_burst.spl) |
| S2 | MongoDB reachable from the internet | Splunk | Exposure | — | Ad hoc, 7 days | [`splunk/s2_internet_exposure.spl`](splunk/s2_internet_exposure.spl) |
| S3 | Successful authentications from MongoBleed burst sources | Splunk | Hunt | High | Ad hoc, 7 days | [`splunk/s3_burst_source_auth_reuse.spl`](splunk/s3_burst_source_auth_reuse.spl) |
| S4 | Vulnerable asset exposure | Splunk | Exposure | — | Ad hoc | [`splunk/s4_vulnerable_assets.spl`](splunk/s4_vulnerable_assets.spl) |
| K1 | MongoBleed-style inbound connection burst on MongoDB hosts | Defender | Detection | High–Critical | Every 1 hour | [`kql/k1_connection_burst.kql`](kql/k1_connection_burst.kql) |
| K2 | Exposed MongoDB listeners | Defender | Exposure | — | Ad hoc, 7 days | [`kql/k2_exposed_listeners.kql`](kql/k2_exposed_listeners.kql) |
| K3 | Vulnerable MongoDB versions | Defender | Exposure | — | Ad hoc | [`kql/k3_vulnerable_versions.kql`](kql/k3_vulnerable_versions.kql) |
| K4 | Follow-on activity from MongoBleed burst sources | Defender | Hunt | High | Ad hoc, 7 days | [`kql/k4_burst_source_follow_on.kql`](kql/k4_burst_source_follow_on.kql) |
| A1 | mongod log: high-velocity connections without client metadata | Splunk | Detection (**not deployable yet**) | High–Critical | — | [`splunk/a1_mongod_log_metadata_ratio.spl`](splunk/a1_mongod_log_metadata_ratio.spl) |

### S1 / K1: Connection burst

Uses Varonis's thresholds: ≥ 100 total connections and ≥ 500 per minute from one source. Severity becomes critical above GOTT Labs' 1000 per minute, or for any burst from a public IP, because MongoDB should never be reachable from the internet. Legitimate drivers use connection pools and rarely open hundreds of new connections per minute from one host.

**Triage:** The meaning of `bytes_in` and `bytes_out` differs by firewall vendor. The server-to-client side carries the leaked memory, so a large response total across thousands of tiny requests supports exploitation. The leak is non-deterministic, so assume any secret held in `mongod` memory is exposed. Rotate DB credentials, keys and tokens for the targeted instance.

### S2 / K2: Exposure

Lists MongoDB servers that **accepted** connections from public IPs (S2), or that listen on all interfaces, are flagged internet-facing by Defender, or accepted public connections (K2). These are exposed to MongoBleed's pre-auth attack surface (Vectra counted more than 200,000 internet-exposed instances), so check their patch or workaround status first.

### S3 / K4: Leaked-credential reuse

These pivot from sources that matched the burst logic over 7 days to successful logons (and, in K4, inbound connections on non-MongoDB ports). Reused credentials may come from other infrastructure; this only catches reuse from the same source. S3's subsearch is subject to Splunk subsearch limits. The appended `__no_burst_sources__` placeholder stops an empty subsearch from turning into an unfiltered search over all successful authentications.

### S4 / K3: Vulnerable versions

K3 combines the Defender Vulnerability Management CVE mapping with a version check against MongoDB's fixed-version table, in case the TVM mapping lags or misses a build. Validate the `SoftwareName` values TVM uses for `mongod` in your tenant. The `has "mongodb"` filter can also match client tools (shell, Compass, database tools), which are not affected server components. Cross-reference with S2 / K2: an instance that is both internet-reachable and vulnerable is the top remediation priority.

### A1: mongod structured log detection (not deployable yet)

This is the most specific published detection (Varonis, GOTT Labs). Per source IP, it counts "Connection accepted" (id 22943) and "client metadata" (id 51800) events. Exploit tools skip the driver handshake, so the metadata ratio collapses toward 0 while connection velocity spikes.
- **Field paths:** taken from published log samples (`id`, `c`, `attr.remote` as `ip:port`, `attr.doc.driver.name`). `spath` is used so the search works whether or not JSON is auto-extracted.
- **Match on the numeric `id`, not the `msg` text:** GOTT's prose and its sample disagree on the msg string.
- **Low-fidelity supporting signal** (b1tByte lab, debug verbosity only): `InvalidBSON` errors with ids 22632, 23074, 21963 and 51803. These can also come from fuzzers or buggy clients.

## Response

1. Confirm the burst source. Internal scanners and load tests are the main benign explanation.
2. For a confirmed burst against a vulnerable version, assume memory disclosure. Rotate all DB users' credentials, application connection strings, keys and tokens held by that instance.
3. Run S3 / K4 for the source IP to look for reuse of leaked credentials.
4. Patch to the fixed version for the branch, or disable zlib network compression as an interim workaround. Remove internet exposure (S2 / K2).

## Sources

- MongoDB SERVER-115508 and MongoDB 7.0 release notes (7.0.28, 2025-12-19)
- Varonis, "MongoBleed (CVE-2025-14847): Risk, Detection & How Varonis Protects You"
- GOTT Labs, "MongoBleed forensics CVE-2025-14847" (2025-12-26)
- b1tByte, "MongoBleed (CVE-2025-14847) in the Logs"
- Vectra AI, "CVE-2025-14847 MongoBleed in the Wild: Identifying MongoDB Exposure and Exploitation with Network Metadata"
- Wiz, "MongoBleed (CVE-2025-14847) exploited in the wild"; Rapid7 ETR
- [joe-desimone/mongobleed](https://github.com/joe-desimone/mongobleed) (public exploit)
