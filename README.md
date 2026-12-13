# Detection Rules

A portfolio of production-tested Splunk correlation searches, sanitized for public sharing.
Each detection includes MITRE ATT&CK mapping, data source requirements, and operational
tuning notes drawn from real-world deployment experience.

> **Note:** Index names, lookup references, field aliases, and environment-specific thresholds
> have been generalized. Detections should be adapted to your data model and tested before
> production deployment.

> **Authorship:** All detection logic in this repository is human-authored and validated in
> production environments. AI tooling (Claude Code) is used only for repository workflow —
> file scaffolding, documentation formatting, and git operations — and has no involvement
> in writing or modifying detection logic.

## Structure

Rules are organized by MITRE ATT&CK tactic. Each detection lives in its own directory
containing a machine-readable `rule.yml` and a human-readable `README.md`.

## Data Source Assumptions

Unless otherwise noted, detections assume:
- **Endpoint telemetry:** Sysmon v13+ with a standard configuration
- **Field naming:** Splunk CIM-compliant field names
- **Log sources:** Normalized to a common `endpoint` index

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

## Threat hunts

Manual hunting queries for targeted investigation — not designed for scheduled alerting.

| Name | Title | Platform | Status |
|---|---|---|---|
| [nemesiis_cve_2026_142748](hunts/nemesiis_cve_2026_142748/) | NemesIIS CVE-2026-142748: Post-Alert Threat Hunt | MDE Advanced Hunting | Production |

## Enrichment searches

| Name | Title | Status |
|---|---|---|
| [CreateADComputers](detections/enrichment/CreateADComputers/) | AD Computer Object Asset Enrichment | Production |

## Structure

```
detections/
└── <tactic>/
    └── TXXXX.YYY_short_name/
        ├── rule.yml    # YAML envelope with inline SPL
        └── README.md   # Data sources, tuning notes, response steps
templates/
└── rule_template.yml   # Blank template for new rules
```

## Usage

Rules are written for Splunk. Paste the `detection.spl` block directly into a new saved search or correlation alert. Adjust `index=` and suppression suggestions from `tuning.suppression_suggestions` to match your environment before promoting to production.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the folder naming convention and sanitization checklist.
