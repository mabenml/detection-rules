# IIS Path Equivalence CVE-2026-105519: Detection Pack

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 (CWE-41, CVSS 8.1, rated Critical by Microsoft) |
| **Product** | Microsoft Internet Information Services (Windows) |
| **Status** | Production |
| **Platforms** | Splunk, Microsoft Defender XDR, Microsoft Sentinel (optional) |
| **Queries** | 6 Splunk, 5 Defender KQL, 1 Sentinel KQL (optional) |
| **Exploitation** | Zero-day; out-of-band Windows update 2026-12-10; CISA KEV 2026-12-10 |

> **Related pack:** NemesIIS (CVE-2026-142748) is a separate .NET Framework flaw, fixed by the 2026-12-08 .NET update. Its Microsoft example also uses the `(X(A))` cookieless segment, but as a POST. **You need both patches.** See [T1190_nemesiis_route_probe](../../detections/initial_access/T1190_nemesiis_route_probe/) and [T1190_nemesiis_asp_tmpfile_write](../../detections/initial_access/T1190_nemesiis_asp_tmpfile_write/).

## Summary

An unauthenticated attacker can bypass access restrictions in applications that use ASP.NET Forms authentication or URL-based authorization (configuration-based restrictions on a protected endpoint). Depending on configuration this can lead to RCE. In some configurations the same request causes an out-of-bounds read or memory leak, or crashes the worker process.

**Mechanism** (Microsoft Security Blog, 2026-12-11): "Crafted cookieless path and query sequences cause IIS to interpret the request path differently, which can bypass authorization checks." Authorization and handler selection end up evaluating different paths from the same request. Microsoft's redacted example:

```
GET /app/(X(A))/secret/h.ashx/[SNIP]/..?\..\[SNIP]\WebResource.axd?id=7
    Request.Path     = /app/WebResource.axd     <- what authorization sees (public resource)
    Request.FilePath = /app/secret/h.ashx       <- what actually executes (protected handler)
```

Microsoft's published request markers are `(x(`, `/..?`, `\..\..`, `%2e%2e`, `%5c%2e%2e` and `webresource.axd`. Microsoft notes "WebResource.axd matches one exploit shape only", and advises correlating requests with w3wp crashes.

## Important context for triage

- Microsoft says the exploit "does not leave evidence on disk", so **web request logs are the primary evidence**.
- Microsoft: "A suspicious request or child process alone is not enough to confirm exploitation."
- As of 2026-12-12, **no IPs, user agents, hashes, web shell names, HTTP status codes or threat actor have been published**. No vendor has confirmed a public PoC (Tenable notes an unverified GitHub claim).
- **Classic path-equivalence forms are deliberately not used as alert logic.** No vendor has confirmed `::$DATA`, 8.3 short names (`~1`), trailing dot/space or `;` for this CVE.
- **IIS may log the decoded path,** so the encoded markers (`%2e%2e`, `%5c%2e%2e`) may only be visible in upstream WAF / proxy logs. That is why S2 exists.

## Fixed builds

A **reboot is required.** An IIS restart or app pool recycle is not enough.

| OS | Fixed at or above | KB |
|---|---|---|
| Server 2016 / Win10 1607 | 10.0.14393.9784 | KB5143581 |
| Server 2019 / Win10 1809 | 10.0.17763.9625 | KB5143582 |
| Win10 21H2 / 22H2 | 10.0.19044.7943 / 10.0.19045.7943 | KB5143583 |
| Server 2022 | 10.0.20348.6019 | KB5143584 |
| Server 2025 | 10.0.26100.34034 | KB5143580 (Hotpatch: KB5143588) |
| Win11 24H2 / 25H2 / 26H2 | 10.0.26100.10251 / 10.0.26200.10251 / 10.0.26300.10251 | KB5143579 (Hotpatch: KB5143587) |
| Win11 26H1 | 10.0.28000.3782 | KB5143578 |

Visual Studio IIS Express may also be affected. No configuration change substitutes for the update. Microsoft lists a custom Azure Front Door WAF rule only as an interim mitigation. **If compromise is suspected, replace ASP.NET machine keys:** stolen keys keep access after patching.

## Prerequisites

| Macro | Example definition | Notes |
|---|---|---|
| `iis_logs` | `index=<iis_index> sourcetype=ms:iis:auto` | Splunk_TA_microsoft-iis, all IIS servers; default W3C fields including `cs-uri-stem` and `cs-uri-query`. |
| `web_request_index` | WAF / reverse proxy / ADC logs | Must keep the **raw, still-encoded** URL. CIM Web fields (`url`, `uri_path`, `uri_query`, `src`, `dest`, `status`, `http_method`, `http_user_agent`). |
| `wineventlog_application` | `index=<wineventlog_index> source="WinEventLog:Application"` | Splunk_TA_windows, classic format. |
| `wineventlog_system` | `index=<wineventlog_index> source="WinEventLog:System"` | Splunk_TA_windows, classic format. |
| `sysmon` | `index=<sysmon_index> source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` | |
| `iis_path_desync_exclusions` | `src="__none__"` | Applications that legitimately emit matching URLs. |
| `iis_w3wp_child_exclusions` | `dest="__none__"` | Known-good w3wp.exe children. |

**Performance:** The `(x(` and `..` markers can't be pre-filtered with indexed terms (`(` is a major breaker), so S1 runs a field filter over the IIS index. Keep the schedule window short (15 min), or scope `iis_logs` to the internet-facing IIS servers that host Forms-auth / URL-authorization applications.

**Defender:** Defender for Endpoint does not collect IIS request logs. Request-level detection here relies on Defender's own AV/AMSI detections (K1) and crash telemetry (K2). K-opt is Microsoft's own request hunt and works only if IIS logs are ingested into Microsoft Sentinel (`W3CIISLog`). Advanced Hunting keeps 30 days of data.

## Queries

Every query here also has a standalone copy in `detections/` or `hunts/` (see `standalone:` in [`pack.yml`](pack.yml)). **Update both copies** when changing a query.

| ID | Title | Platform | Type | Severity | Schedule | File |
|---|---|---|---|---|---|---|
| S1 | Path/query desync exploit attempts in IIS logs | Splunk | Detection | Medium–Critical | `*/15 * * * *`, -20m, throttle src+dest 24h | [`splunk/s1_iis_desync_attempt.spl`](splunk/s1_iis_desync_attempt.spl) |
| S2 | Path/query desync exploit attempts in WAF / proxy logs | Splunk | Detection | Medium–Critical | — | [`splunk/s2_waf_desync_attempt.spl`](splunk/s2_waf_desync_attempt.spl) |
| S3 | Exploit-shaped request followed by w3wp.exe crash | Splunk | Detection | Critical | — | [`splunk/s3_desync_request_w3wp_crash.spl`](splunk/s3_desync_request_w3wp_crash.spl) |
| S4 | Suspicious child processes of w3wp.exe | Splunk | Detection | Medium–Critical | — | [`splunk/s4_w3wp_suspicious_child.spl`](splunk/s4_w3wp_suspicious_child.spl) |
| S5 | w3wp.exe writing server-side script / config files | Splunk | Hunt | High | Ad hoc | [`splunk/s5_w3wp_script_write.spl`](splunk/s5_w3wp_script_write.spl) |
| S6 | Vulnerable asset exposure, scoped to IIS hosts | Splunk | Exposure | — | Ad hoc | [`splunk/s6_vulnerable_iis_assets.spl`](splunk/s6_vulnerable_iis_assets.spl) |
| K1 | Defender detections for CVE-2026-105519 | Defender | Hunt | — | Ad hoc, 14 days | [`kql/k1_defender_detections.kql`](kql/k1_defender_detections.kql) |
| K2 | w3wp.exe crashes / faults | Defender | Hunt | — | Ad hoc, 14 days | [`kql/k2_w3wp_crashes.kql`](kql/k2_w3wp_crashes.kql) |
| K3 | Suspicious child processes of w3wp.exe | Defender | Detection | Medium–Critical | Every 24 hours | [`kql/k3_w3wp_suspicious_child.kql`](kql/k3_w3wp_suspicious_child.kql) |
| K4 | w3wp.exe writing server-side script / config files | Defender | Hunt | High | Ad hoc, 7 days | [`kql/k4_w3wp_script_write.kql`](kql/k4_w3wp_script_write.kql) |
| K5 | Vulnerable asset exposure, by IIS presence and internet exposure | Defender | Exposure | — | Ad hoc | [`kql/k5_vulnerable_iis_assets.kql`](kql/k5_vulnerable_iis_assets.kql) |
| K-opt | Request-shape hunt on `W3CIISLog` | Sentinel | Hunt (**requires IIS logs in Sentinel**) | Medium–Critical | Ad hoc, 14 days | [`kql/kopt_sentinel_w3ciislog_desync.kql`](kql/kopt_sentinel_w3ciislog_desync.kql) |

### S1 / S2 / K-opt: Exploit-shaped requests

The markers come directly from Microsoft's published hunt. They are matched on both the logged form and a URL-decoded form of stem+query, so they hit whether IIS logged the path encoded or decoded. `WebResource.axd` is never an indicator on its own: it is a legitimate ASP.NET handler on most sites, so it only counts together with a desync marker. The status code is shown for triage only, since no source has published which response codes mean success.

| Condition | Severity |
|---|---|
| `webresource_axd_desync`, or `cookieless_x_segment` + any traversal marker | Critical |
| `cookieless_x_segment`, `traversal_at_query_boundary` or `backslash_traversal` alone | High |
| `encoded_traversal` alone | Medium |

"Medium" on its own is generic path-traversal scanning that every internet-facing server receives. Consider routing it to a dashboard instead of the alert queue, and run the cookieless + traversal combination as the alert.

For S2, an encoded marker that reaches the WAF but appears decoded in IIS is expected. Use the WAF `action` field (if your source has one) to see whether the request was blocked.

### S3: Request-to-crash correlation

S3 implements Microsoft's guidance to correlate suspicious requests with crash events, because the out-of-bounds read variant can crash w3wp.exe. Crash sources:
- Application log EventCode 1000 (Application Error) with "Faulting application name: w3wp.exe".
- System log `Microsoft-Windows-WAS` EventCode 5011 (worker process fatal communication error with WAS, named by Microsoft) and 5009 (worker process terminated unexpectedly).

The correlation key is the Splunk `host` short name of the IIS server. The 10-minute buckets can split a request and its crash across a bucket edge. For retro-hunting, run over a longer window with `span=30m`.

### S4 / K3: Suspicious w3wp.exe children

This is Microsoft's post-exploitation hunt for this campaign: discovery commands run from w3wp.exe (`whoami`, `hostname`, `ipconfig`, `tasklist`, `netstat -ano`, `net user`, `route print`), plus shells and LOLBins.
- **Not CVE-specific.** A hit means code execution inside an IIS application from any cause (this CVE, NemesIIS, or a web shell).
- **Severity is raised for discovery commands and machine-key access.** Microsoft: stolen machine keys "maintain access after the security update is installed".

### S5 / K4: Script / config written by w3wp.exe

This is a post-exploitation web shell drop. Microsoft says CVE-2026-105519 itself leaves nothing on disk, but follow-on RCE commonly lands a web shell. It follows cyber-defence.io's published rule: w3wp.exe writing `.aspx` / `.ashx` / `.asmx` / `.asp` / `.cshtml` / `.config` outside `Temporary ASP.NET Files`. Normal ASP.NET dynamic compilation writes only inside that folder. Some CMS platforms and SharePoint legitimately write these files from w3wp.exe, so baseline before scheduling.

### S6 / K5: Vulnerable assets

CVE-2026-105519 is an OS (IIS) CVE, so scanners will flag every unpatched Windows build whether or not IIS is installed. S6 tags flagged hosts that ran w3wp.exe in the last 30 days, and K5 also adds Defender's internet-facing flag, so you can prioritise. Host naming must match between the `Vulnerabilities` and `Endpoint` data models.

### K1 / K2: Defender detections and crashes

- **K1** covers the Microsoft-published Defender Antivirus detections `Exploit:Win32/IISMemLeak.BT` and `Exploit:Script/IISLeak.A`. It also includes the IISNemes (CVE-2026-142748) and IISAuthBypass families; the `ThreatFamily` column shows which one fired. Blocking depends on server version and AMSI configuration.
- **K2** is Microsoft's published crash hunt. Microsoft notes "ActionType names vary; tune them for your tenant", so run it once without the `ActionType` filter to see what your tenant records for w3wp.exe faults. A spike of w3wp faults on an internet-facing, unpatched IIS server is the signature of the out-of-bounds read variant.

## Response

1. **S1 / S2 critical or S3:** Identify the targeted application and confirm whether it uses Forms auth or URL authorization. Review what the protected handler in the request (`Request.FilePath`) exposes.
2. Check S4 / K3 and S5 / K4 on the same server for follow-on code execution or a web shell.
3. Run K1 for Defender `IISMemLeak` / `IISLeak` detections on the host.
4. Install the OOB update and **reboot** (see the table above). Confirm with S6 / K5.
5. If compromise is suspected, **replace ASP.NET machine keys** and any secrets the application could read.
6. Make sure the NemesIIS (.NET Framework) update is also installed.

## Sources

- Microsoft Security Blog, "Critical ASP.NET/IIS vulnerabilities: exploitation, mitigation and Microsoft Defender guidance" (2026-12-11)
- MSRC customer guidance for the out-of-band IIS security update CVE-2026-105519 (2026-12-10, rev. 2026-12-12)
- CISA alert "Critical Vulnerabilities Impacting ASP.NET and .NET Framework Require Immediate Patching" (2026-12-10, rev. 12-11)
- Tenable FAQ (2026-12-10), watchTowr FAQ (2026-12-10/11), Censys advisory (2026-12-10), cyber-defence.io "Anatomy of an attack: CVE-2026-105519" (2026-12-11)
- [Microsoft Support — KB5143580](https://support.microsoft.com/help/5143580)
- [CyberScoop — Microsoft emergency out-of-band IIS patch](https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/)
