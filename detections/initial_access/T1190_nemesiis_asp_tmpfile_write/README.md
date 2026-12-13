# T1190 — NemesIIS CVE-2026-142748: Suspicious File Creation by IIS Worker Process

| Field | Value |
|---|---|
| **Tactic** | Initial Access |
| **Technique** | T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2026-142748 |
| **Severity** | High |
| **Confidence** | High |
| **Status** | Production |
| **SIEM** | Microsoft Defender for Endpoint |
| **Data Sources** | DeviceFileEvents |

> **Source pack:** This query is also `K1` in [cve_2026_142748_nemesiis](../../../cve_packs/cve_2026_142748_nemesiis/). Keep both copies in sync.

## What this detects

CVE-2026-142748 (NemesIIS) abuses the ASP.NET dynamic compilation pipeline to drop files into the Temporary ASP.NET Files directory by way of path traversal or by writing through the Windows component store (`winsxs`). This rule fires when `w3wp.exe` creates a `.vb` or `.cmdline` file in Temporary ASP.NET Files that meets either of two conditions:

- The filename does not match the standard ASP.NET JIT compilation naming convention (`App_Web_*`, `App_Theme_*`, `App_Code_*`, etc.)
- The resolved path contains `winsxs` or a parent-directory traversal sequence (`\..\..\ `)

Standard ASP.NET compilation output is excluded by the naming regex and path filters, keeping the false-positive rate low in environments where IIS regularly JIT-compiles pages.

## Data source requirements

- **Microsoft Defender for Endpoint** enrolled on IIS host(s) with file event collection enabled
- `DeviceFileEvents` table must be populated — verify via Advanced Hunting in MDE or in Microsoft Sentinel if using the MDE connector
- No additional add-ons or connectors required beyond standard MDE onboarding

## Tuning notes

**Standard environments:** The naming regex covers all built-in ASP.NET compilation prefixes (`App_Web_`, `App_Theme_`, `App_global.asax_`, `App_Code_`, `App_SubCode_`, `App_Browsers_`, `App_WebReferences_`). Run in alert-only mode for 48 hours and review `FileName` to confirm no local framework generates non-standard names.

**Custom build providers:** Third-party or in-house ASP.NET build providers may produce files with names outside the regex. Add a secondary exclusion to `suppression_suggestions` for any observed benign patterns before promoting to enforcement.

**Dev/staging servers:** Suppress by `DeviceName` for known development IIS instances to reduce alert fatigue during active build cycles.

## Response

1. Check `FolderPath` immediately — a path containing `winsxs` or `\..\..\ ` confirms active exploitation; isolate the host before proceeding
2. Pull IIS access logs (or WAF logs) for the host in the 60 seconds before `Timestamp` to identify the source request and attacker IP
3. Retrieve and inspect the created file — a `.cmdline` or non-standard `.vb` file may be a webshell component; preserve a copy before any remediation
4. Query `DeviceFileEvents` for the same host and timeframe (`InitiatingProcessFileName == "w3wp.exe"`) to identify any additional files created in the same exploitation chain
5. Check `DeviceNetworkEvents` for outbound connections from `w3wp.exe` around `Timestamp` to detect command-and-control callbacks
6. Apply the Microsoft patch for CVE-2026-142748 and review IIS `requestFiltering` and path normalization configuration

## References

- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [Microsoft Security Response Center — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
