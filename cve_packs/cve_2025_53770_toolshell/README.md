# SharePoint ToolShell CVE-2025-53770 / CVE-2025-53771: Detection Pack

| Field | Value |
|---|---|
| **CVE** | CVE-2025-53770 (CVSS 9.8, unauthenticated RCE via deserialization), CVE-2025-53771 (spoofing / path traversal) |
| **Patch bypass of** | CVE-2025-49704, CVE-2025-49706 |
| **Product** | On-premises SharePoint Server 2016, 2019, Subscription Edition (SharePoint Online not affected) |
| **Status** | Production |
| **Platforms** | Splunk, Microsoft Defender XDR |
| **Queries** | 6 Splunk, 5 KQL |
| **Threat actors** | Linen Typhoon, Violet Typhoon, Storm-2603 (Warlock / LockBit ransomware) |

## Kill chain these queries are built around

1. **Auth bypass and RCE:** `POST /_layouts/15/ToolPane.aspx?DisplayMode=Edit&a=/ToolPane.aspx` with a spoofed Referer of `/_layouts/SignOut.aspx` (CVE-2025-49706).
   - The CVE-2025-53771 bypass of the 49706 patch adds a trailing slash, `/ToolPane.aspx/`. The 49706 patch only checked that the path *ends with* `ToolPane.aspx`.
   - The POST body carries `MSOtlPn_Uri` / `MSOtlPn_DWP` with a Scorecard `ExcelDataSet` / `CompressedDataTable` payload (deserialization RCE, CVE-2025-49704 / CVE-2025-53770).
2. **Web shell drop:** `w3wp.exe → cmd.exe → powershell.exe -EncodedCommand` writes a web shell (`spinstall0.aspx` and variants) into `...\Web Server Extensions\1[56]\TEMPLATE\LAYOUTS\`.
3. **Key theft:** `GET /_layouts/15/spinstall0.aspx` returns the ASP.NET MachineKey (`ValidationKey` / `DecryptionKey`).
4. **Persistence that survives patching:** Stolen keys are used to forge signed `__VIEWSTATE` payloads (ysoserial `TypeConfuseDelegate`). This gives persistent RCE until the machine keys are rotated.
5. **Hands-on-keyboard:** whoami, PsExec, Impacket/WMI, Mimikatz (LSASS), GPO-deployed ransomware.

**The attack is pre-authentication, so SharePoint ULS and audit logs will not show it.** IIS logs are the primary web telemetry. Absence of `spinstall0.aspx` does not mean no compromise: the Canadian Centre for Cyber Security found compromises without it. Hunt on behavior, not just the file name.

## Fixed versions

| Product | Update |
|---|---|
| SharePoint Subscription Edition | KB5002768 |
| SharePoint 2019 | KB5002754 (+ language pack KB5002753) |
| SharePoint 2016 | KB5002760 (+ language pack KB5002759) |

**After patching a host that was exposed, rotate machine keys** (`Set-SPMachineKey` then `Update-SPMachineKey`, or the Machine Key Rotation timer job) and run `iisreset` on every SharePoint server. Patching alone does not stop ViewState RCE with stolen keys.

## Prerequisites

| Macro | Example definition | Notes |
|---|---|---|
| `sharepoint_iis_logs` | `index=<iis_index> sourcetype=ms:iis:auto` | Splunk_TA_microsoft-iis; scope to SharePoint WFEs if possible. **Requires `cs(Referer)` and `cs(User-Agent)` in IIS W3C logging (Referer is off by default).** |
| `sysmon` | `index=<sysmon_index> source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"` | Splunk Add-on for Sysmon. S5 needs SHA256 in `<HashAlgorithms>`, and EventCode 7 (ImageLoad) enabled to catch IIS module DLLs. |
| `toolshell_w3wp_child_exclusions` | `dest="__none__"` | e.g. `(dest="X" AND process="*known-good*")` |
| `toolshell_layouts_file_exclusions` | `Image="__none__"` | SharePoint patching / installer writes to LAYOUTS. |

**Field handling:** Splunk_TA_microsoft-iis provides both raw W3C fields (`cs_uri_stem`, `cs_Referer`, `c_ip`, …) and CIM aliases (`uri_path`, `http_referrer`, `src`, …). The searches coalesce both, so they work with whichever is present.

**Defender:** Defender for Endpoint does not collect IIS HTTP request logs, so the web-request layer (S1/S2) has no direct KQL equivalent. Defender covers it with its own detections (K1). Advanced Hunting keeps 30 days of data.

## Queries

Every query here also has a standalone copy in `detections/` or `hunts/` (see `standalone:` in [`pack.yml`](pack.yml)). **Update both copies** when changing a query.

| ID | Title | Platform | Type | Severity | Schedule | File |
|---|---|---|---|---|---|---|
| S1 | ToolShell exploit attempts in IIS logs | Splunk | Detection | Medium–Critical | `*/15 * * * *`, -20m, throttle src+dest 24h | [`splunk/s1_iis_exploit_attempt.spl`](splunk/s1_iis_exploit_attempt.spl) |
| S2 | All `/_layouts/` activity from sources that sent the exploit request | Splunk | Hunt | — | Ad hoc, 7–30 days | [`splunk/s2_exploit_source_layouts_activity.spl`](splunk/s2_exploit_source_layouts_activity.spl) |
| S3 | Suspicious child processes of w3wp.exe | Splunk | Detection | High–Critical | — | [`splunk/s3_w3wp_suspicious_child.spl`](splunk/s3_w3wp_suspicious_child.spl) |
| S4 | Web shell / script written to SharePoint LAYOUTS | Splunk | Detection | Medium–Critical | — | [`splunk/s4_layouts_webshell_write.spl`](splunk/s4_layouts_webshell_write.spl) |
| S5 | ToolShell file hash IOC retro-hunt | Splunk | Hunt | Critical | Ad hoc | [`splunk/s5_hash_ioc_retrohunt.spl`](splunk/s5_hash_ioc_retrohunt.spl) |
| S6 | Vulnerable asset exposure | Splunk | Exposure | — | Ad hoc | [`splunk/s6_vulnerable_assets.spl`](splunk/s6_vulnerable_assets.spl) |
| K1 | Defender detections for ToolShell exploitation | Defender | Hunt | — | Ad hoc, 7 days | [`kql/k1_defender_alerts.kql`](kql/k1_defender_alerts.kql) |
| K2 | w3wp.exe spawning shells, with in-line `-EncodedCommand` decode | Defender | Detection | Medium–Critical | Every 24 hours | [`kql/k2_w3wp_shell_encoded_decode.kql`](kql/k2_w3wp_shell_encoded_decode.kql) |
| K3 | Web shell / script written to SharePoint LAYOUTS | Defender | Detection | Medium–Critical | Every 24 hours | [`kql/k3_layouts_webshell_write.kql`](kql/k3_layouts_webshell_write.kql) |
| K4 | ToolShell / Storm-2603 file hash IOC retro-hunt | Defender | Hunt | Critical | Ad hoc, 30 days | [`kql/k4_hash_ioc_retrohunt.kql`](kql/k4_hash_ioc_retrohunt.kql) |
| K5 | Vulnerable asset exposure | Defender | Exposure | — | Ad hoc | [`kql/k5_vulnerable_assets.kql`](kql/k5_vulnerable_assets.kql) |

### S1: Exploit attempts in IIS logs

A POST to `ToolPane.aspx` carrying a `SignOut.aspx` Referer has no legitimate use; real web-part editing comes from an authenticated page with a site Referer. Treat `signout_referer_post` and `trailing_slash_patch_bypass` as true positives until proven otherwise. **The HTTP status code does not show whether exploitation succeeded:** Eye Security observed successful exploitation returning 302, so do not filter on 200.

| Indicator | Severity |
|---|---|
| `signout_referer_post`, `trailing_slash_patch_bypass`, `webshell_access_success` | Critical |
| `viewstate_in_query_string`, `webshell_access_attempt`, or ≥ 2 indicators | High |
| `signout_referer_other_method`, `exploit_query_string`, `scripted_client_toolpane`, `known_campaign_user_agent` (alone) | Medium |

### S2: Post-exploitation `/_layouts/` activity

Eye Security notes the web shell "filename can be anything". Instead of matching names, this lists everything the exploiting IPs touched afterwards, including new `.aspx` / `.ashx` pages and forged ViewState calls. The subsearch is subject to Splunk subsearch limits (10,000 results / 60 s by default).

### S3 / K2: Suspicious w3wp.exe children

These cover the published chain `w3wp.exe → cmd.exe → powershell.exe -EncodedCommand` (Microsoft, Eye Security, Unit 42) and hands-on-keyboard recon. They are not limited to SharePoint, since w3wp spawning shells is high-signal on any IIS server; `sharepoint_app_pool` / `AppPool` shows whether the parent was a SharePoint application pool. The string `JABiAGEAcwBlADYANABTAHQAcgBpAG4AZwAgAD0` is the CISA-published UTF-16LE base64 of `$base64String =`, the start of the observed web shell dropper.

K2 is based on Microsoft's published "Post-exploitation PowerShell dropping web shell" hunt, with two changes:
- **Explicit parentheses.** Microsoft's original `... contains "ClientId" and ... contains <path15> or ...` applied the path condition only to `ClientId`, because KQL `and` binds tighter than `or`.
- **No direct `cmd.exe` child required,** so PowerShell launched directly by w3wp.exe is also caught.

### S4 / K3: Web shell written to LAYOUTS

- **Microsoft-published file names:** `spinstall*`, `spupdate`, `SpLogoutLayout`, `SP.UI.TitleView`, `queryruleaddtool`, `ClientId`.
- **Eye Security / Microsoft add:** `debug_dev.js` (web.config aggregator), plus `info3.aspx` (CISA), `xxx.aspx` and `3plx.aspx`.
- **CU noise:** SharePoint CUs legitimately write to LAYOUTS. Correlate `new_server_script_in_layouts` hits with your patch window, and exclude the installer/patching processes you see there.

### S5 / K4: Hash IOC retro-hunt

These use the 19 SHA-256 values from Microsoft's 2025-07-22 IOC table: `spinstall0.aspx`, web shell variants, 12 `IIS_Server_dll.dll` IIS-module backdoor samples, `SharpHostInfo.x64.exe` and `xd.exe`.
- **S5 (Sysmon) event codes:** 1 (process create), 7 (image load, which catches IIS module DLLs loaded into w3wp.exe), 15 (FileCreateStreamHash) and 29 (FileExecutableDetected).
- **K4 (Defender):** `DeviceImageLoadEvents` catches `IIS_Server_dll.dll` loaded as an IIS module.

### K1: Defender detections

Covers the Microsoft-published AV detection names `Exploit:Script/SuspSignoutReq.A`, `Exploit:Script/SuspSignoutReqBody.A`, `Trojan:Win32/HijackSharePointServer.A` and `Trojan:PowerShell/MachineKeyFinder.DA!amsi`.

## Response

1. **S1 critical:** Isolate the WFE from the internet, and pull S2 for the source IP to establish what it touched afterwards.
2. Check S3 / S4 / K2 / K3 on every farm server for a web shell drop. Absence of `spinstall0.aspx` is not proof of no compromise.
3. **Rotate machine keys** (`Set-SPMachineKey` → `Update-SPMachineKey`) and run `iisreset` on all SharePoint servers. Without this, stolen keys keep giving ViewState RCE after patching.
4. Patch (see the table above) and confirm with S6 / K5.
5. Hunt for hands-on-keyboard follow-on: PsExec, Impacket, LSASS access, GPO changes. Storm-2603 has deployed ransomware via GPO.

## Sources

- [Microsoft Security Blog — Disrupting active exploitation of on-premises SharePoint vulnerabilities](https://www.microsoft.com/en-us/security/blog/2025/07/22/disrupting-active-exploitation-of-on-premises-sharepoint-vulnerabilities/) (2025-07-22, updated 07-23)
- [Eye Security — SharePoint under siege](https://labs.eye.security/sharepoint-under-siege/)
- [Kaspersky Securelist — ToolShell: a story of five vulnerabilities in Microsoft SharePoint](https://securelist.com/toolshell-explained/117045/)
- CISA CMA Sigma 251132, "Detects ToolShell CVE-2025-53770 Exploitation IOCs and Activity" (aba8967f-6613-47a8-87d1-e5d7aae31e9b)
- Palo Alto Unit 42, Trend Micro, Splunk Threat Research ("Beyond the Patch: SharePoint Exploits and ... IIS Module Persistence")
