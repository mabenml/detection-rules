# IIS CVE-2026-105519: Vulnerable Asset Exposure (Scoped to IIS Hosts)

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Production |
| **Platform** | Splunk |
| **Data Sources** | CIM Vulnerabilities data model; CIM Endpoint.Processes data model |

> **Source pack:** This query is also `S6` in [cve_2026_105519_iis_path_desync](../../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync. Equivalent on the other platform: [iis_cve_2026_105519_vulnerable_assets_mde](../iis_cve_2026_105519_vulnerable_assets_mde/).

## What this shows

Lists hosts with scanner findings for CVE-2026-105519 and tags those that ran w3wp.exe in the last 30 days, since scanners flag every unpatched Windows build whether or not IIS is installed.

Returns flagged hosts with `runs_iis` and the w3wp.exe launch count, sorted IIS hosts first.

## Prerequisites

- CIM `Vulnerabilities` data model, accelerated (the search uses `summariesonly=true`)
- CIM `Endpoint.Processes` data model, accelerated (the search uses `summariesonly=true`)

## How to use it

- Patch hosts with `runs_iis = yes` first; a reboot is required
- Host naming must match between the Vulnerabilities and Endpoint data models

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
