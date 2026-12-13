# React2Shell CVE-2025-55182: Detection Pack

| Field | Value |
|---|---|
| **CVE** | CVE-2025-55182 (React); CVE-2025-66478 (Next.js, rejected as a duplicate) |
| **Product** | React Server Components (`react-server-dom-webpack` / `-parcel` / `-turbopack`), Next.js App Router |
| **CVSS** | 10.0 |
| **Status** | Production |
| **Platforms** | Splunk |
| **Queries** | 3 Splunk (2 detections, 1 exposure) |

> **Note:** This pack holds the base searches only. The original research notes were not retained, so the background below is reconstructed from the public sources in [References](#references).

## Summary

React2Shell is an unauthenticated remote code execution flaw in how React Server Components decode Flight protocol payloads sent to Server Function endpoints. A crafted request with a `Next-Action` header can reach a deserialization path. The payload uses chunk self-references (`$@n`), `__proto__` / `:constructor` references and internal response fields (`_response`, `_prefix`, `_formData`), and it escalates to `child_process` execution in the Node.js server.

Apps can be exploitable even if they don't define any Server Functions, as long as they support React Server Components. A public proof-of-concept was released on 2025-12-04, the day after disclosure.

## Affected and fixed versions

| Component | Affected | Fixed |
|---|---|---|
| `react-server-dom-webpack` / `-parcel` / `-turbopack` | 19.0.0, 19.1.0–19.1.1, 19.2.0 | 19.0.1, 19.1.2, 19.2.1 |
| Next.js (App Router) | 15.x and 16.x lines, 14.3.0 canaries | 15.0.5, 15.1.9, 15.2.6, 15.3.6, 15.4.8, 15.5.7, 16.0.7 |

Later React patch releases (19.0.3 / 19.1.4 / 19.2.3) are cited by some vendors and also address follow-on React Server Components advisories. Upgrade to the latest patch in your release line.

## Queries

Every query here also has a standalone copy in `detections/` or `hunts/` (see `standalone:` in [`pack.yml`](pack.yml)). **Update both copies** when changing a query.

| ID | Title | Type | Severity | File |
|---|---|---|---|---|
| S1 | Exploit attempts in web or WAF logs | Detection | Medium–Critical | [`splunk/s1_exploit_attempt_web_waf.spl`](splunk/s1_exploit_attempt_web_waf.spl) |
| S2 | Suspicious child processes of Node.js / Next.js | Detection | High–Critical | [`splunk/s2_node_suspicious_child_process.spl`](splunk/s2_node_suspicious_child_process.spl) |
| S3 | Vulnerable asset exposure | Exposure | — | [`splunk/s3_vulnerable_assets.spl`](splunk/s3_vulnerable_assets.spl) |

### S1: Exploit attempts in web or WAF logs

Matches POST requests carrying a `Next-Action` header, then tags payload indicators:

| Indicator | Meaning | Severity contribution |
|---|---|---|
| `placeholder_action_id` | `Next-Action: x`, the placeholder action ID used by public PoCs | — |
| `proto_pollution` | `__proto__` in the request | Critical |
| `child_process_call` | `child_process`, `execSync` or `mainModule` in the request | Critical |
| `resolved_model_status` | `resolved_model` chunk status used to forge a resolved chunk | — |
| `constructor_ref` | `:constructor` property-path reference | — |
| `chunk_self_reference` | `$@<n>` Flight chunk reference | — |
| `internal_response_fields` | `_formData`, `_prefix` or `_response` | — |

Severity is critical for `proto_pollution` or `child_process_call`, high for two or more indicators, and medium otherwise.

### S2: Suspicious child processes of Node.js / Next.js

Watches shells, download tools, recon binaries and Windows LOLBins spawned by `node`, `next-server` or `bun`. It raises to critical for download-and-execute, `/tmp` or `/dev/shm` staging, `/dev/tcp` reverse shells, base64 decoding, encoded PowerShell, AMSI bypass strings, and known miner/RMM names (`xmrig`, `meshagent`).

### S3: Vulnerable asset exposure

Lists scanner findings for both CVE IDs from the CIM `Vulnerabilities` data model.

## Data source requirements

- **S1:** WAF, reverse proxy or ADC logs that capture **request headers and request bodies**. Most indicators are in the POST body, so header-only or URL-only web logs will only see `placeholder_action_id`, if that. Define the `web_request_index` macro.
- **S2:** Endpoint process telemetry mapped to the CIM `Endpoint.Processes` data model (accelerated), covering the Linux and Windows hosts that run Node.js. Define `react2shell_child_process_exclusions` (start with `dest="__none__"`).
- **S3:** Vulnerability scanner data mapped to the CIM `Vulnerabilities` data model. The tstats searches use `summariesonly=true`, so the data models must be accelerated.

## Tuning notes

- **S2 build hosts:** CI runners and developer workstations legitimately run `node` that spawns `sh`, `bash`, `curl` and so on during installs and builds. Scope S2 to production application servers, or exclude build hosts through the exclusions macro.
- **S2 critical regex:** The `-e(nc|ncodedcommand)?\s` alternative also matches common benign flags such as `set -e` and `grep -e`. Review the first critical hits before trusting the severity.

## Response

1. **S1 critical, or any S2 hit on a server that S1 flagged:** Treat the Node.js host as compromised. Capture process listings, network connections, and the app's environment variables (cloud keys and DB credentials in env are a common target).
2. Pivot from the host in S2 to outbound connections and any files written to `/tmp`, `/dev/shm` or the app directory around `first_seen`.
3. Rotate every secret the application process could read.
4. Upgrade React and Next.js to fixed versions (see the table above) and redeploy. Confirm with S3 on the next scan.

## References

- [React — Critical Security Vulnerability in React Server Components](https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components)
- [Vercel — Summary of CVE-2025-55182](https://vercel.com/changelog/cve-2025-55182)
- [Tenable — React2Shell (CVE-2025-55182)](https://www.tenable.com/blog/react2shell-cve-2025-55182-react-server-components-rce)
- [JFrog — CVE-2025-55182 and CVE-2025-66478 ("React2Shell"): All you need to know](https://research.jfrog.com/post/react2shell/)
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
