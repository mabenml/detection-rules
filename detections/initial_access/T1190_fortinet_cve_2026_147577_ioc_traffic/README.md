# T1190 — Fortinet CVE-2026-147577: Traffic Involving Published IOC IPs

| Field | Value |
|---|---|
| **Tactic** | Initial Access |
| **Technique** | T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2026-147577 (FG-IR-26-290) |
| **Severity** | High (Critical when a FortiManager/FortiAnalyzer asset is involved) |
| **Confidence** | High |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | CIM `Network_Traffic` data model (accelerated) |

> **Companion rules:** [T1190_fortinet_cve_2026_147577_admin_access](../T1190_fortinet_cve_2026_147577_admin_access/) (admin interface exposure) and [T1098_fortinet_cve_2026_147577_fortigate_admin_change](../../persistence/T1098_fortinet_cve_2026_147577_fortigate_admin_change/) (downstream FortiGate account changes).

## What this detects

CVE-2026-147577 is an authentication bypass (CWE-287) in the FortiManager and FortiAnalyzer administrative interface. It allows an unauthenticated attacker to execute commands via crafted HTTP/HTTPS requests. Fortinet reports active exploitation and has published four attack-origin IPs:

| IOC IP |
|---|
| `166.88.100.226` |
| `13.193.195.208` |
| `96.126.191.254` |
| `107.149.105.246` |

This rule matches any accelerated `Network_Traffic` record with one of these IPs as source or destination. It then enriches both sides against the `fortinet_mgmt_assets` lookup and sets `relationship` and `severity` based on the result:

| relationship | Meaning | severity |
|---|---|---|
| `IOC -> FMG/FAZ` | Inbound connection from an IOC to a management appliance, which is probable exploitation attempt | critical |
| `FMG/FAZ -> IOC` | Management appliance calling out to an IOC, which suggests possible post-compromise callback | critical |
| `IOC <-> other asset` | IOC traffic not involving a known FMG/FAZ | high |

**Affected versions:** FortiManager / FortiAnalyzer (incl. Cloud) 8.0.1–8.0.2 and 7.6.8. Fixed in 8.0.3+ and 7.6.9+. The 7.4 and 7.2 branches are not affected.

## Data source requirements

- Firewall or flow logs mapped to the CIM `Network_Traffic` data model, with **acceleration enabled**. The search uses `summariesonly=true`, so unaccelerated or not-yet-summarized data is not searched.
- `fortinet_mgmt_assets` lookup with fields `ip` and `asset_name`, listing every FortiManager and FortiAnalyzer. **Include each appliance's public/NAT IP as well as its internal IP.** If the traffic source logs pre-NAT destinations, an inbound hit on the appliance's public VIP will not match its internal IP and will be scored `high` instead of `critical`.

## Tuning notes

**Retro-hunt:** Exploitation preceded public disclosure. Run once manually over the full summary range (e.g. the last 30–90 days) in addition to the scheduled run.

**IOC maintenance:** IOCs are hardcoded. If Fortinet updates FG-IR-26-290 with new IPs, update both `IN (...)` lists. Retire the rule once all appliances are patched and the retro-hunt window is covered, since attack IPs on shared infrastructure age quickly.

## Response

1. **critical / `IOC -> FMG/FAZ`:** Treat the appliance as potentially compromised. Confirm its version, and check for `/tmp/a_auth_keys.bak` with `diagnose system filesystem list tmp`.
2. **critical / `FMG/FAZ -> IOC`:** Assume compromise. Isolate the appliance's management access and preserve logs before patching.
3. Review the appliance's admin users and API users for unknown accounts, and check event logs for logins from the IOC IPs.
4. Pivot to [T1098_fortinet_cve_2026_147577_fortigate_admin_change](../../persistence/T1098_fortinet_cve_2026_147577_fortigate_admin_change/) for admin or account changes pushed to managed FortiGates after `first_seen`.
5. Patch to 8.0.3+ / 7.6.9+. Fortinet notes that patching alone is not sufficient if the device was already accessed.
6. Block the IOC IPs at the perimeter.

## References

- [FortiGuard PSIRT — FG-IR-26-290](https://fortiguard.fortinet.com/psirt/FG-IR-26-290)
- [The Hacker News — Critical Fortinet flaw](https://thehackernews.com/2026/12/critical-fortinet-flaw-allowing.html)
- [SecurityAffairs — Fortinet fixes critical FortiManager flaw exploited in the wild](https://securityaffairs.com/205197/hacking/fortinet-fixes-critical-fortimanager-flaw-exploited-in-the-wild.html)
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
