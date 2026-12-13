# IIS CVE-2026-105519: IIS Worker Process Crashes (Defender)

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | MDE Advanced Hunting |
| **Data Sources** | DeviceEvents; DeviceInfo |
| **Lookback** | Last 14 days |

> **Source pack:** This query is also `K2` in [cve_2026_105519_iis_path_desync](../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync.

## What this hunts for

Microsoft's published w3wp.exe crash / fault hunt, bucketed hourly per device with internet-facing status, to surface the out-of-bounds read variant.

## When to use this

- Correlating with the Defender detections or request-shape hunts
- Checking unpatched internet-facing IIS servers for crash spikes

## Prerequisites

- `DeviceInfo` table
- `DeviceEvents` table

## Reading the results

Microsoft notes "ActionType names vary; tune them for your tenant". Run once without the ActionType filter to see what your tenant records for w3wp.exe faults. A spike on an internet-facing, unpatched IIS server is the out-of-bounds read variant's signature.

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
