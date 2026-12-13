# IIS CVE-2026-105519: Defender Detections (Defender)

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | MDE Advanced Hunting |
| **Data Sources** | DeviceEvents; AlertInfo; AlertEvidence |
| **Lookback** | Last 14 days |

> **Source pack:** This query is also `K1` in [cve_2026_105519_iis_path_desync](../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync.

## What this hunts for

Summarizes Defender Antivirus detections and alerts for the Microsoft-published CVE-2026-105519 families (Exploit:Win32/IISMemLeak.BT, Exploit:Script/IISLeak.A) plus the IISNemes (CVE-2026-142748) and IISAuthBypass families.

## When to use this

- Triage of Defender alerts on IIS servers
- Defender coverage of the request layer, which Defender for Endpoint does not log directly

## Prerequisites

- `AlertInfo` table
- `AlertEvidence` table
- `DeviceEvents` table

## Reading the results

`Families` and `CVEs` show which family fired. Blocking depends on server version and AMSI configuration.

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
