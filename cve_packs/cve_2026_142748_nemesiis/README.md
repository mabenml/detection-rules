# NemesIIS CVE-2026-142748: Detection Pack

| Field | Value |
|---|---|
| **CVE** | CVE-2026-142748 |
| **Product** | Microsoft IIS / ASP.NET (.NET Framework) |
| **Status** | Production |
| **Platforms** | Splunk, Microsoft Defender XDR |
| **Queries** | 1 Splunk, 2 KQL |
| **Fix** | .NET Framework security update, 2026-12-08 |

> **Related pack:** [cve_2026_105519_iis_path_desync](../cve_2026_105519_iis_path_desync/) covers CVE-2026-105519, a separate IIS path-equivalence flaw fixed by the 2026-12-10 Windows OOB update. Both use the `(X(A))` cookieless segment, but NemesIIS requests are POSTs. **You need both patches.**

## Summary

NemesIIS probes for vulnerable IIS endpoints with ASP.NET route-manipulation patterns before triggering the full exploit. It then abuses the ASP.NET dynamic compilation pipeline to drop files into the `Temporary ASP.NET Files` directory, either through path traversal or by writing through the Windows component store (`winsxs`).

These queries cover three stages:
1. **Probe** at the network layer (S1).
2. **File drop** on the host (K1).
3. **Post-alert scoping** across process, file and network activity from `w3wp.exe` (K2).

## Queries

| ID | Title | Platform | Type | Severity | Schedule | File | Standalone copy |
|---|---|---|---|---|---|---|---|
| S1 | Probe pattern in WAF logs | Splunk | Detection | High | `*/5 * * * *` | [`splunk/s1_waf_route_probe.spl`](splunk/s1_waf_route_probe.spl) | [T1190_nemesiis_route_probe](../../detections/initial_access/T1190_nemesiis_route_probe/) |
| K1 | Suspicious file creation by IIS worker process | Defender | Detection | High | `*/15 * * * *` | [`kql/k1_asp_tmpfile_write.kql`](kql/k1_asp_tmpfile_write.kql) | [T1190_nemesiis_asp_tmpfile_write](../../detections/initial_access/T1190_nemesiis_asp_tmpfile_write/) |
| K2 | Post-alert threat hunt (w3wp.exe timeline) | Defender | Hunt | — | Ad hoc | [`kql/k2_post_alert_timeline_hunt.kql`](kql/k2_post_alert_timeline_hunt.kql) | [nemesiis_cve_2026_142748](../../hunts/nemesiis_cve_2026_142748/) |

Each standalone copy's README has the full detail: signature tables, tuning notes, parameters and response steps.

### S1: Probe pattern in WAF logs

Fires on WAF or reverse proxy requests from external IPs containing:
- `/(x(a))/`, the ASP.NET route-pattern construct;
- `/(s(`, the cookieless session prefix;
- URL-encoded Unicode `%e2%80%9d` and `%e2%80%a8`;
- `shared…sub…new` paths;
- triple-dot traversal in ASPX paths.

A populated `winsxs_target` means the attacker has already profiled the target.

### K1: Suspicious file creation by w3wp.exe

Fires when `w3wp.exe` creates a `.vb` or `.cmdline` file in `Temporary ASP.NET Files` whose name doesn't match the standard ASP.NET compilation naming (`App_Web_*` etc.), or whose path contains `winsxs` or a `\..\..\` traversal.

### K2: Post-alert timeline hunt

Unions `w3wp.exe` child processes, file artifacts (winsxs, Temporary ASP.NET Files) and outbound connections to public IPs into one timeline for the target hosts. Set `TargetDevices`, `ExcludedRanges` and the lookback window before running.

## Prerequisites

- **S1:** `waf_events` macro pointing to your WAF index and sourcetype, and optionally the `asset_inventory_lookup` lookup (`ip` → `name`).
- **K1 / K2:** Defender for Endpoint on the IIS hosts, with `DeviceFileEvents`, `DeviceProcessEvents` and `DeviceNetworkEvents` populated.

## Response

1. If S1 and K1 fire on the same host within minutes of each other, exploitation is likely underway. Isolate the host.
2. Run K2 for the host to build the process → file → network timeline.
3. Retrieve and preserve any dropped `.vb` / `.cmdline` file, and block the source IP at the perimeter.
4. Apply the .NET Framework update for CVE-2026-142748, and the CVE-2026-105519 Windows OOB update.

## References

- [Microsoft Security Response Center — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
