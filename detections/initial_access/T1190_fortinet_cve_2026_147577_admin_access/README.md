# T1190 — Fortinet CVE-2026-147577: FortiManager/FortiAnalyzer Admin Interface Access from Untrusted Source

| Field | Value |
|---|---|
| **Tactic** | Initial Access |
| **Technique** | T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2026-147577 (FG-IR-26-290) |
| **Severity** | High (allowed traffic) / Medium (blocked only) |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | CIM `Network_Traffic` data model (accelerated), `fortinet_mgmt_assets` and `fortinet_mgmt_admin_allowlist` lookups |

> **Companion rules:** [T1190_fortinet_cve_2026_147577_ioc_traffic](../T1190_fortinet_cve_2026_147577_ioc_traffic/) (published IOC IPs) and [T1098_fortinet_cve_2026_147577_fortigate_admin_change](../../persistence/T1098_fortinet_cve_2026_147577_fortigate_admin_change/) (downstream FortiGate account changes).

## What this detects

CVE-2026-147577 is exploited through crafted HTTP/HTTPS requests to the FortiManager / FortiAnalyzer administrative interface. Fortinet's interim mitigation is to restrict that interface to trusted administrator IPs, either with local-in policies or with trusted hosts on every admin account.

This rule does not depend on IOCs. It fires on any connection to a known FMG/FAZ on TCP 80 or 443 from a source not listed in `fortinet_mgmt_admin_allowlist`. That covers attackers using infrastructure outside the published IOC list, and it validates that the mitigation is actually in place.

| severity | Condition |
|---|---|
| high | At least one connection from the source was **allowed** |
| medium | All connections were blocked (exposure attempt, no access) |

## Data source requirements

- Firewall or flow logs mapped to the CIM `Network_Traffic` data model, with **acceleration enabled** (`summariesonly=true`).
- `fortinet_mgmt_assets` lookup (`ip`, `asset_name`) listing every FortiManager / FortiAnalyzer. It supplies the destination filter through a subsearch. Include public/NAT IPs if the traffic logs record pre-NAT destinations.
- `fortinet_mgmt_admin_allowlist` lookup with a `src` field and a non-null `allowed` field for each approved admin source. By default lookups match exactly. To allowlist subnets, set **`match_type = CIDR(src)`** in the lookup definition.

## Tuning notes

**Admin ports:** The rule only watches 80/443. If your appliances serve the admin GUI on a non-default HTTPS port, add it to `dest_port IN (...)`.

**Baseline first:** Run over the past 7 days before scheduling. Every legitimate admin source should appear and be added to the allowlist. After that, every remaining hit means the interface is reachable from somewhere it shouldn't be.

**Blocked-only noise:** If the appliances are already protected by a perimeter block, medium-severity hits on blocked traffic can be suppressed (see `rule.yml`).

## Response

1. **high:** Identify `src`. If it is external or unknown, treat it as a probable exploitation attempt. Check the appliance version and look for `/tmp/a_auth_keys.bak` (`diagnose system filesystem list tmp`).
2. Review the appliance's admin login events and admin/API user list around `first_seen` to `last_seen`.
3. Pivot to [T1098_fortinet_cve_2026_147577_fortigate_admin_change](../../persistence/T1098_fortinet_cve_2026_147577_fortigate_admin_change/) for downstream changes on managed FortiGates.
4. Enforce the mitigation: local-in policies or trusted hosts for all administrators, or disable the HTTP/HTTPS admin interface until patched.
5. Patch to 8.0.3+ / 7.6.9+.

## References

- [FortiGuard PSIRT — FG-IR-26-290](https://fortiguard.fortinet.com/psirt/FG-IR-26-290)
- [The Hacker News — Critical Fortinet flaw](https://thehackernews.com/2026/12/critical-fortinet-flaw-allowing.html)
- [SecurityAffairs — Fortinet fixes critical FortiManager flaw exploited in the wild](https://securityaffairs.com/205197/hacking/fortinet-fixes-critical-fortimanager-flaw-exploited-in-the-wild.html)
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
