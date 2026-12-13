# T1190 — NemesIIS CVE-2026-142748: Probe Pattern in WAF Logs

| Field | Value |
|---|---|
| **Tactic** | Initial Access |
| **Technique** | T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2026-142748 |
| **Severity** | High |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | WAF / reverse proxy logs (`waf_events` macro) |

> **Source pack:** This query is also `S1` in [cve_2026_142748_nemesiis](../../../cve_packs/cve_2026_142748_nemesiis/). Keep both copies in sync.

> **Companion rule:** Pair with [T1190_nemesiis_asp_tmpfile_write](../T1190_nemesiis_asp_tmpfile_write/) (MDE endpoint rule) to correlate network-layer probe activity with host-side exploitation evidence.

## What this detects

NemesIIS probes for vulnerable IIS endpoints before triggering the full exploit. This rule fires on WAF or reverse proxy log entries containing one or more of the following signatures in the request URI:

| Pattern | Significance |
|---|---|
| `/(x(a))/` | ASP.NET route-pattern construct abused by NemesIIS to test for path resolution quirks |
| `/(s(` | ASP.NET session-state path prefix used to probe cookieless session handling |
| `%e2%80%9d` | URL-encoded Unicode right double quotation mark (U+201D) — injected to test for parser confusion |
| `%e2%80%a8` | URL-encoded Unicode line separator (U+2028) — injected to break naive log parsers and WAF rules |
| `...` + `aspx` | Triple-dot path traversal probe targeting ASPX endpoints |

RFC 1918, loopback, and link-local source IPs are excluded so the rule focuses on inbound external traffic. Field names are coalesced across common WAF log schemas to remain vendor-agnostic.

## Data source requirements

- WAF or reverse proxy logs forwarded to Splunk — vendor-agnostic; tested patterns accommodate field name variations across common products
- Define the `waf_events` macro in Splunk to point to your WAF index and sourcetype before deploying
- The `asset_inventory_lookup` lookup (used to resolve destination IPs to system names) must exist in your environment; update the lookup name in the SPL if yours differs
- URI fields (`uri_path`, `uri`, `url`) should be present in structured log events; the `rex` fallback on `_raw` handles log formats that embed the URI in the raw event string without a dedicated field

## Tuning notes

**Macro setup:** Create the `waf_events` macro before deploying: *Settings → Advanced Search → Search macros → New*. Set the definition to your WAF index and sourcetype, e.g. `index=waf sourcetype=pan:traffic` or equivalent.

**Asset lookup:** If your environment uses a different lookup for IP-to-hostname resolution, update the `lookup` command in the SPL. If no asset lookup exists, remove the lookup and `coalesce` lines — the alert will still fire with raw destination IPs.

**False positive baseline:** The `/(x(a))/` and `/(s(` patterns are highly specific to ASP.NET route manipulation and are not expected in legitimate traffic. The Unicode sequences are similarly uncommon. Run for 24 hours and review `src_ip` — the primary FP source is authorized scanning, suppressible by IP or CIDR.

**Pentest suppression:** Add your pentest CIDR ranges to the `NOT cidrmatch` block or use the suppression suggestions in `rule.yml`.

## Response

1. Check `winsxs_target` in the alert — a populated value indicates the probe included a WinSxS path, suggesting the attacker has already profiled the target and is in the active exploitation phase; escalate immediately
2. Pivot to the companion MDE rule (`T1190_nemesiis_asp_tmpfile_write`) — if both fire within minutes of each other on the same `dest_host`, exploitation is likely underway
3. Enrich `src_ip` against threat intelligence — NemesIIS tooling has been observed from scanning infrastructure with prior CVE exploitation history
4. Pull the full HTTP session from the WAF for the `src_ip` in the alert window — additional probe requests in the same session may reveal the attacker's recon scope
5. If `target_system_name` resolves to a known IIS host, review its MDE `DeviceFileEvents` for `w3wp.exe` file creation events (see companion rule)
6. Block `src_ip` at the perimeter and confirm the patch for CVE-2026-142748 is applied to the targeted system

## References

- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [Microsoft Security Response Center — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
