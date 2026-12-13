# T1098 — Fortinet CVE-2026-147577: Admin or Account Changes on Managed FortiGate

| Field | Value |
|---|---|
| **Tactic** | Persistence |
| **Technique** | T1098 — Account Manipulation; T1136.001 — Create Account: Local Account |
| **CVE** | CVE-2026-147577 (FG-IR-26-290) |
| **Severity** | Medium |
| **Confidence** | Low |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | FortiGate system event logs (`fortigate_event_index` macro) |

> **Companion rules:** [T1190_fortinet_cve_2026_147577_ioc_traffic](../../initial_access/T1190_fortinet_cve_2026_147577_ioc_traffic/) and [T1190_fortinet_cve_2026_147577_admin_access](../../initial_access/T1190_fortinet_cve_2026_147577_admin_access/). This rule is most valuable as a pivot after either companion rule fires.

## What this detects

A FortiManager compromised through CVE-2026-147577 holds administrative control over every FortiGate it manages. Fortinet's advisory does not describe specific post-exploitation activity on managed devices. However, creating or modifying privileged accounts is a well-established persistence step after management-plane compromise.

This rule fires on FortiGate configuration-change events (`Add` / `Edit`) against these configuration paths:

| cfgpath | Object |
|---|---|
| `system.admin` | Administrator accounts |
| `system.api-user` | REST API administrators / tokens |
| `system.accprofile` | Admin access profiles (permission sets) |
| `user.local` | Local user accounts (e.g. VPN users) |

Results are grouped by device, acting user, and config path, with the interface (`ui`) the change came through.

## Data source requirements

- FortiGate event logs forwarded to Splunk (Fortinet FortiGate Add-on, sourcetype `fortigate_event`) with `subtype=system` configuration-change events. These are enabled by default.
- Define the `fortigate_event_index` macro to point to your FortiGate index.

## Tuning notes

**Not CVE-specific:** This is a general privileged-change rule scoped by CVE context. It will fire on every legitimate admin change, so expect a high FP rate unless it is narrowed.

**Narrow to FortiManager-originated changes:** Changes pushed from FortiManager carry a distinctive `ui` value. Confirm the exact string in your environment, then consider alerting only on those, or raising severity for them. That ties the rule to the CVE's actual blast-radius path.

**Change-management correlation:** Suppress changes made by approved admins through the GUI/CLI that match an open change ticket.

## Response

1. Validate each change in `objects` / `attributes` with the device owner. Any unrecognized admin or API user should be considered attacker-created.
2. If `interface` shows the change came from FortiManager, check that FortiManager for compromise. Look for `/tmp/a_auth_keys.bak` (`diagnose system filesystem list tmp`), and pivot to the companion rules.
3. Disable or delete unauthorized accounts, rotate credentials and API keys for all admins on the affected device, and review trusted-host settings.
4. Review the full configuration diff on the device for other unauthorized changes (policies, VPN, local-in policies).
5. Patch FortiManager / FortiAnalyzer to 8.0.3+ / 7.6.9+.

## References

- [FortiGuard PSIRT — FG-IR-26-290](https://fortiguard.fortinet.com/psirt/FG-IR-26-290)
- [SecurityAffairs — Fortinet fixes critical FortiManager flaw exploited in the wild](https://securityaffairs.com/205197/hacking/fortinet-fixes-critical-fortimanager-flaw-exploited-in-the-wild.html)
- [MITRE ATT&CK T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)
