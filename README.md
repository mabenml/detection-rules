# Detection Rules

A portfolio of detection engineering content for Splunk (SPL) and Microsoft Defender XDR (KQL),
sanitized for public sharing: scheduled detections, threat hunts, exposure queries, and
CVE-focused detection packs that span both platforms. Each query includes MITRE ATT&CK mapping,
data source requirements, and operational notes drawn from real-world deployment experience.

> **Note:** Index names, lookup references, field aliases, and environment-specific thresholds
> have been generalized. Detections should be adapted to your data model and tested before
> production deployment.

> **Authorship:** All detection logic in this repository is human-authored and validated in
> production environments. AI tooling (Claude Code) is used only for repository workflow —
> file scaffolding, documentation formatting, and git operations — and has no involvement
> in writing or modifying detection logic.

## Structure

Detections are organized by MITRE ATT&CK tactic, and threat hunts sit alongside them in
`hunts/`. Each query lives in its own directory, with a machine-readable YAML file and a
human-readable `README.md`. CVE packs group every query for one vulnerability in one place.

## Data Source Assumptions

Unless otherwise noted, queries assume:
- **Splunk:** Sysmon v13+ with a standard configuration, CIM-compliant field names, and
  accelerated data models for `tstats` searches
- **Microsoft Defender XDR:** Defender for Endpoint onboarding, with queries written against
  Advanced Hunting tables
- **Environment specifics:** Index names, lookups, and tuning exclusions are abstracted behind
  macros that you define for your environment

## Detection index

| ID | Title | Tactic | Severity | Status |
|---|---|---|---|---|
| [T1190](detections/initial_access/T1190_nemesiis_asp_tmpfile_write/) | NemesIIS CVE-2026-142748: Suspicious File Creation by IIS Worker Process | Initial Access | High | Production |
| [T1190](detections/initial_access/T1190_nemesiis_route_probe/) | NemesIIS CVE-2026-142748: Probe Pattern in WAF Logs | Initial Access | High | Production |
| [T1566.001](detections/initial_access/T1566.001_spearphishing_attachment/) | Suspicious Email Attachment Execution via Outlook | Initial Access | High | Production |
| [T1552.001](detections/credential_access/T1552.001_cleartext_password_powershell/) | Cleartext Password in PowerShell Script | Credential Access | Medium | Production |
| [T1190](detections/initial_access/T1190_fortinet_cve_2026_147577_ioc_traffic/) | Fortinet CVE-2026-147577: Traffic Involving Published IOC IPs | Initial Access | High | Production |
| [T1190](detections/initial_access/T1190_fortinet_cve_2026_147577_admin_access/) | Fortinet CVE-2026-147577: FortiManager/FortiAnalyzer Admin Interface Access from Untrusted Source | Initial Access | High | Production |
| [T1098](detections/persistence/T1098_fortinet_cve_2026_147577_fortigate_admin_change/) | Fortinet CVE-2026-147577: Admin or Account Changes on Managed FortiGate | Persistence | Medium | Production |
| [T1059.001](detections/execution/T1059.001_toolshell_cve_2025_53770_w3wp_child_process/) | ToolShell CVE-2025-53770: Suspicious Child Process of IIS Worker Process | Execution | Critical | Production |
| [T1059.001](detections/execution/T1059.001_toolshell_cve_2025_53770_w3wp_child_process_mde/) | ToolShell CVE-2025-53770: w3wp.exe Spawning Shells with Encoded Command Decode (Defender) | Execution | Critical | Production |
| [T1059](detections/execution/T1059_iis_cve_2026_105519_w3wp_child_process/) | IIS CVE-2026-105519: Suspicious Child Process of IIS Worker Process | Execution | Critical | Production |
| [T1059](detections/execution/T1059_iis_cve_2026_105519_w3wp_child_process_mde/) | IIS CVE-2026-105519: Suspicious Child Process of IIS Worker Process (Defender) | Execution | Critical | Production |
| [T1059](detections/execution/T1059_react2shell_cve_2025_55182_node_child_process/) | React2Shell CVE-2025-55182: Suspicious Child Process of Node.js / Next.js | Execution | Critical | Production |
| [T1190](detections/initial_access/T1190_iis_cve_2026_105519_desync_attempt/) | IIS CVE-2026-105519: Path/Query Desynchronization Attempt in IIS Logs | Initial Access | Critical | Production |
| [T1190](detections/initial_access/T1190_iis_cve_2026_105519_desync_attempt_waf/) | IIS CVE-2026-105519: Path/Query Desynchronization Attempt in WAF / Proxy Logs | Initial Access | Critical | Production |
| [T1190](detections/initial_access/T1190_iis_cve_2026_105519_desync_w3wp_crash/) | IIS CVE-2026-105519: Desync Request Followed by w3wp.exe Crash | Initial Access | Critical | Production |
| [T1190](detections/initial_access/T1190_mongobleed_cve_2025_14847_connection_burst/) | MongoBleed CVE-2025-14847: Connection Burst to MongoDB | Initial Access | Critical | Draft |
| [T1190](detections/initial_access/T1190_mongobleed_cve_2025_14847_connection_burst_mde/) | MongoBleed CVE-2025-14847: Inbound Connection Burst on MongoDB Hosts (Defender) | Initial Access | Critical | Draft |
| [T1190](detections/initial_access/T1190_mongobleed_cve_2025_14847_mongod_log_metadata_ratio/) | MongoBleed CVE-2025-14847: High-Velocity Connections Without Client Metadata (mongod logs) | Initial Access | Critical | Draft |
| [T1190](detections/initial_access/T1190_react2shell_cve_2025_55182_exploit_attempt_waf/) | React2Shell CVE-2025-55182: Exploit Attempt in Web or WAF Logs | Initial Access | Critical | Production |
| [T1190](detections/initial_access/T1190_toolshell_cve_2025_53770_iis_exploit_attempt/) | ToolShell CVE-2025-53770: Exploit Attempts in SharePoint IIS Logs | Initial Access | Critical | Production |
| [T1505.003](detections/persistence/T1505.003_toolshell_cve_2025_53770_layouts_webshell_write/) | ToolShell CVE-2025-53770: Web Shell Written to SharePoint LAYOUTS Directory | Persistence | Critical | Production |
| [T1505.003](detections/persistence/T1505.003_toolshell_cve_2025_53770_layouts_webshell_write_mde/) | ToolShell CVE-2025-53770: Web Shell Written to SharePoint LAYOUTS Directory (Defender) | Persistence | Critical | Production |

## Threat hunts

Manual hunting queries for targeted investigation — not designed for scheduled alerting.

| Name | Title | Platform | Status |
|---|---|---|---|
| [nemesiis_cve_2026_142748](hunts/nemesiis_cve_2026_142748/) | NemesIIS CVE-2026-142748: Post-Alert Threat Hunt | MDE Advanced Hunting | Production |
| [iis_cve_2026_105519_defender_detections_mde](hunts/iis_cve_2026_105519_defender_detections_mde/) | IIS CVE-2026-105519: Defender Detections (Defender) | MDE Advanced Hunting | Production |
| [iis_cve_2026_105519_request_shape_sentinel](hunts/iis_cve_2026_105519_request_shape_sentinel/) | IIS CVE-2026-105519: Request-Shape Hunt on W3CIISLog (Sentinel) | Microsoft Sentinel | Production |
| [iis_cve_2026_105519_w3wp_crashes_mde](hunts/iis_cve_2026_105519_w3wp_crashes_mde/) | IIS CVE-2026-105519: IIS Worker Process Crashes (Defender) | MDE Advanced Hunting | Production |
| [iis_cve_2026_105519_w3wp_script_write](hunts/iis_cve_2026_105519_w3wp_script_write/) | IIS CVE-2026-105519: w3wp.exe Writing Server-Side Script or Config Files | Splunk | Production |
| [iis_cve_2026_105519_w3wp_script_write_mde](hunts/iis_cve_2026_105519_w3wp_script_write_mde/) | IIS CVE-2026-105519: w3wp.exe Writing Server-Side Script or Config Files (Defender) | MDE Advanced Hunting | Production |
| [mongobleed_cve_2025_14847_auth_reuse](hunts/mongobleed_cve_2025_14847_auth_reuse/) | MongoBleed CVE-2025-14847: Successful Authentications from Burst Sources | Splunk | Draft |
| [mongobleed_cve_2025_14847_follow_on_mde](hunts/mongobleed_cve_2025_14847_follow_on_mde/) | MongoBleed CVE-2025-14847: Follow-on Activity from Burst Sources (Defender) | MDE Advanced Hunting | Draft |
| [toolshell_cve_2025_53770_defender_alerts_mde](hunts/toolshell_cve_2025_53770_defender_alerts_mde/) | ToolShell CVE-2025-53770: Defender Detections (Defender) | MDE Advanced Hunting | Production |
| [toolshell_cve_2025_53770_exploit_source_activity](hunts/toolshell_cve_2025_53770_exploit_source_activity/) | ToolShell CVE-2025-53770: SharePoint Activity from Exploiting Sources | Splunk | Production |
| [toolshell_cve_2025_53770_hash_iocs](hunts/toolshell_cve_2025_53770_hash_iocs/) | ToolShell CVE-2025-53770: File Hash IOC Retro-Hunt | Splunk | Production |
| [toolshell_cve_2025_53770_hash_iocs_mde](hunts/toolshell_cve_2025_53770_hash_iocs_mde/) | ToolShell CVE-2025-53770: File Hash IOC Retro-Hunt (Defender) | MDE Advanced Hunting | Production |

## CVE detection packs

Multi-query coverage for a single vulnerability: detections, hunts, and exposure queries across Splunk and Microsoft Defender XDR, grouped by CVE. Each query is a standalone file that can be pasted directly; `pack.yml` records each query's type, MITRE mapping, severity, and schedule. Every pack query also has a standalone copy in `detections/` or `hunts/` (listed under `standalone:` in `pack.yml`); **update both copies** when changing a query.

| Pack | CVE | Product | Queries | Status |
|---|---|---|---|---|
| [cve_2025_55182_react2shell](cve_packs/cve_2025_55182_react2shell/) | CVE-2025-55182 | React Server Components / Next.js | 3 Splunk | Production |
| [cve_2025_14847_mongobleed](cve_packs/cve_2025_14847_mongobleed/) | CVE-2025-14847 | MongoDB Server | 5 Splunk, 4 KQL | Draft |
| [cve_2025_53770_toolshell](cve_packs/cve_2025_53770_toolshell/) | CVE-2025-53770 / CVE-2025-53771 | SharePoint Server (on-prem) | 6 Splunk, 5 KQL | Production |
| [cve_2026_105519_iis_path_desync](cve_packs/cve_2026_105519_iis_path_desync/) | CVE-2026-105519 | Microsoft IIS | 6 Splunk, 6 KQL | Production |
| [cve_2026_142748_nemesiis](cve_packs/cve_2026_142748_nemesiis/) | CVE-2026-142748 | Microsoft IIS / ASP.NET | 1 Splunk, 2 KQL | Production |

## Exposure searches

Vulnerability-management queries that list vulnerable or exposed assets for a CVE. Run ad hoc, not for alerting.

| Name | Title | Platform | Status |
|---|---|---|---|
| [iis_cve_2026_105519_vulnerable_assets](detections/exposure/iis_cve_2026_105519_vulnerable_assets/) | IIS CVE-2026-105519: Vulnerable Asset Exposure (Scoped to IIS Hosts) | Splunk | Production |
| [iis_cve_2026_105519_vulnerable_assets_mde](detections/exposure/iis_cve_2026_105519_vulnerable_assets_mde/) | IIS CVE-2026-105519: Vulnerable Asset Exposure by IIS Presence (Defender Vulnerability Management) | Defender XDR | Production |
| [mongobleed_cve_2025_14847_exposed_listeners_mde](detections/exposure/mongobleed_cve_2025_14847_exposed_listeners_mde/) | MongoBleed CVE-2025-14847: Exposed MongoDB Listeners (Defender) | Defender XDR | Draft |
| [mongobleed_cve_2025_14847_internet_exposure](detections/exposure/mongobleed_cve_2025_14847_internet_exposure/) | MongoBleed CVE-2025-14847: MongoDB Reachable from the Internet | Splunk | Draft |
| [mongobleed_cve_2025_14847_vulnerable_assets](detections/exposure/mongobleed_cve_2025_14847_vulnerable_assets/) | MongoBleed CVE-2025-14847: Vulnerable Asset Exposure | Splunk | Draft |
| [mongobleed_cve_2025_14847_vulnerable_versions_mde](detections/exposure/mongobleed_cve_2025_14847_vulnerable_versions_mde/) | MongoBleed CVE-2025-14847: Vulnerable MongoDB Versions (Defender Vulnerability Management) | Defender XDR | Draft |
| [react2shell_cve_2025_55182_vulnerable_assets](detections/exposure/react2shell_cve_2025_55182_vulnerable_assets/) | React2Shell CVE-2025-55182: Vulnerable Asset Exposure | Splunk | Production |
| [toolshell_cve_2025_53770_vulnerable_assets](detections/exposure/toolshell_cve_2025_53770_vulnerable_assets/) | ToolShell CVE-2025-53770: Vulnerable Asset Exposure | Splunk | Production |
| [toolshell_cve_2025_53770_vulnerable_assets_mde](detections/exposure/toolshell_cve_2025_53770_vulnerable_assets_mde/) | ToolShell CVE-2025-53770: Vulnerable Asset Exposure (Defender Vulnerability Management) | Defender XDR | Production |

## Enrichment searches

| Name | Title | Status |
|---|---|---|
| [CreateADComputers](detections/enrichment/CreateADComputers/) | AD Computer Object Asset Enrichment | Production |

## Structure

```
detections/
├── <tactic>/
│   └── TXXXX.YYY_short_name/
│       ├── rule.yml    # YAML envelope with inline SPL or KQL
│       └── README.md   # Data sources, tuning notes, response steps
└── exposure/
    └── <name>/         # Vulnerable / exposed asset queries (type: exposure)
cve_packs/
└── cve_YYYY_NNNNN_short_name/
    ├── pack.yml        # Pack metadata, prerequisites, and a manifest of every query
    ├── README.md       # Vulnerability background, query notes, response steps
    ├── splunk/         # One .spl file per Splunk query
    └── kql/            # One .kql file per Defender XDR / Sentinel query
hunts/
└── <name>/
    ├── hunt.yml        # Manual hunting query with parameters
    └── README.md
templates/
├── rule_template.yml   # Blank template for single-search rules
└── pack_template.yml   # Blank template for CVE packs
```

## Usage

**Single-search rules:** Paste the `detection.spl` (or `detection.kql`) block directly into a new saved search, correlation alert, or custom detection. Adjust `index=` and suppression suggestions from `tuning.suppression_suggestions` to match your environment before promoting to production.

**CVE packs:** Define the macros listed under `prerequisites` in `pack.yml`, then paste each query file directly into Splunk or Advanced Hunting. Use the `schedule`, `time_range`, and `throttle` values in the query's `pack.yml` entry. Queries marked `deployable: false` depend on telemetry that is not yet onboarded.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the folder naming convention and sanitization checklist.
