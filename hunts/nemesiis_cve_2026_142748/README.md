# NemesIIS CVE-2026-142748: Post-Alert Threat Hunt

| Field | Value |
|---|---|
| **CVE** | CVE-2026-142748 |
| **Type** | Manual Threat Hunt |
| **Status** | Production |
| **Platform** | Microsoft Defender for Endpoint — Advanced Hunting |
| **Tables** | `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents` |

> **Source pack:** This query is also `K2` in [cve_2026_142748_nemesiis](../../cve_packs/cve_2026_142748_nemesiis/). Keep both copies in sync.

> **Companion detections:** This hunt is designed for follow-up investigation after either automated alert fires — [T1190_nemesiis_asp_tmpfile_write](../../detections/initial_access/T1190_nemesiis_asp_tmpfile_write/) (MDE) or [T1190_nemesiis_route_probe](../../detections/initial_access/T1190_nemesiis_route_probe/) (Splunk WAF).

## When to use this

- An automated NemesIIS detection has fired and you need a full timeline of w3wp.exe activity on the affected host
- Proactive hunting on IIS hosts that were exposed during the CVE-2026-142748 disclosure window before patching
- Post-incident forensics to establish scope across process, file, and network dimensions in a single query

## Parameters

Set these `let` bindings at the top of the query before running.

| Parameter | What to set | Notes |
|---|---|---|
| `TargetDevices` | FQDN(s) of the IIS host(s) to investigate | `DeviceName` in MDE is typically the FQDN; verify in the portal if unsure |
| `ExcludedRanges` | Your organization's own public IP CIDR(s) | Prevents your own scanners/proxies from generating Outbound Network hits |
| `LookbackStart` | Start of the investigation window | Default is `ago(7d)`; narrow to the suspected compromise timeframe to reduce noise |
| `LookbackEnd` | End of the investigation window | Default is `now()`; set a fixed timestamp for reproducible forensic runs |

## Signal categories

The query returns a unified timeline with a `Category` field on every row.

**`Process Spawning`**
w3wp.exe spawned a process from the suspicious child list. This is the strongest indicator of active exploitation — IIS worker processes have no legitimate reason to launch shells, reconnaissance tools (`whoami.exe`, `nltest.exe`, `net.exe`), or compilers (`vbc.exe`, `csc.exe`).

**`File Artifact`**
w3wp.exe wrote a file into `winsxs` or created a `.vb`/`.cmdline` file in Temporary ASP.NET Files. Cross-reference `Detail` (the full path) against the timestamp of any Process Spawning hits — file writes preceding a child process spawn suggest a drop-and-execute pattern.

**`Outbound Network`**
w3wp.exe made an outbound connection to a public IP. Private, loopback, link-local, and org-owned ranges are pre-filtered. `Detail` contains `IP:port`; `Artifact` contains the remote URL if available. Any hit here after a Process Spawning or File Artifact event is a strong C2 indicator.

## Reading the results

Sort order is `Timestamp desc` by default. For triage, reverse the sort to read the timeline forward and identify the initial trigger event. The key sequence to look for:

1. **File Artifact** (drop) → **Process Spawning** (execute) → **Outbound Network** (callback): confirms full exploitation chain
2. **File Artifact** only: potential partial exploitation or failed attempt — retrieve and inspect the file
3. **Process Spawning** only: exploitation may have preceded the lookback window — widen `LookbackStart`
4. **Outbound Network** only: possible pre-existing compromise unrelated to this CVE — broaden the hunt scope

## Pivot steps

- **Process Spawning hit:** Pull the full process tree — re-run `DeviceProcessEvents` filtered to the `AccountName` and a 5-minute window around `Timestamp` to find any grandchild processes
- **File Artifact hit:** Check whether the file still exists using `DeviceFileEvents` with `ActionType == "FileDeleted"` after the creation timestamp — deletion shortly after creation suggests cleanup behavior
- **Outbound Network hit:** Pivot on `Detail` (remote IP) across all devices in your tenant to identify lateral spread or other compromised IIS hosts reaching the same C2 infrastructure

## References

- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [Microsoft Security Response Center — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
