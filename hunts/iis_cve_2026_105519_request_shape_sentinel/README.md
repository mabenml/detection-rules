# IIS CVE-2026-105519: Request-Shape Hunt on W3CIISLog (Sentinel)

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | Microsoft Sentinel |
| **Data Sources** | W3CIISLog (Microsoft Sentinel, via AMA/MMA) |
| **Lookback** | Last 14 days |

> **Source pack:** This query is also `K-opt` in [cve_2026_105519_iis_path_desync](../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync.

## What this hunts for

Microsoft's published request-marker hunt for Sentinel workspaces that ingest IIS logs, with WebResource.axd counted only when combined with another marker.

## When to use this

- Only when IIS logs are ingested into Microsoft Sentinel (W3CIISLog)

## Prerequisites

- `W3CIISLog` table

## Reading the results

Severity follows the Splunk IIS-log detection: critical for WebResource.axd desync or cookieless + traversal, high for a single unencoded marker, medium for encoded traversal alone. POSTs with a cookieless segment are labelled as the NemesIIS shape.

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
