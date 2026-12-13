# IIS CVE-2026-105519: Vulnerable Asset Exposure by IIS Presence (Defender Vulnerability Management)

| Field | Value |
|---|---|
| **CVE** | CVE-2026-105519 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Production |
| **Platform** | Microsoft Defender XDR |
| **Data Sources** | DeviceTvmSoftwareVulnerabilities; DeviceProcessEvents; DeviceInfo |

> **Source pack:** This query is also `K5` in [cve_2026_105519_iis_path_desync](../../../cve_packs/cve_2026_105519_iis_path_desync/). Keep both copies in sync. Equivalent on the other platform: [iis_cve_2026_105519_vulnerable_assets](../iis_cve_2026_105519_vulnerable_assets/).

## What this shows

Lists devices mapped to CVE-2026-105519 (and NemesIIS CVE-2026-142748) by Defender Vulnerability Management, prioritised by IIS presence and internet exposure.

Returns devices with `RunsIis`, last w3wp.exe launch, internet-facing flag and recommended updates, sorted IIS + internet-facing first.

## Prerequisites

- `DeviceInfo` table
- `DeviceTvmSoftwareVulnerabilities` table
- `DeviceProcessEvents` table

## How to use it

- Patch IIS + internet-facing devices first; a reboot is required
- Install the NemesIIS .NET Framework update as well

## References

- <https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519>
- <https://cyberscoop.com/microsoft-emergency-out-of-band-iis-patch-cve-2026-105519/>
