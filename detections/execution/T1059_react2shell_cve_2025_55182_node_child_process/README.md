# T1059.004 — React2Shell CVE-2025-55182: Suspicious Child Process of Node.js / Next.js

| Field | Value |
|---|---|
| **Tactic** | Execution |
| **Technique** | T1059.004 — Command and Scripting Interpreter: Unix Shell; T1059.001 — Command and Scripting Interpreter: PowerShell; T1190 — Exploit Public-Facing Application |
| **CVE** | CVE-2025-55182 |
| **Severity** | Dynamic: High–Critical |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | CIM Endpoint.Processes data model (accelerated) |

> **Source pack:** This query is also `S2` in [cve_2025_55182_react2shell](../../../cve_packs/cve_2025_55182_react2shell/). Keep both copies in sync.

## What this detects

Detects shells, download tools, recon binaries and Windows LOLBins spawned by node, next-server or bun, the post-exploitation pattern of React2Shell (CVE-2025-55182). Raised to critical for download-and-execute, /tmp or /dev/shm staging, reverse shells, base64 decoding, encoded PowerShell, AMSI bypass strings and known miner / RMM names.

Watches child processes of `node`, `next-server` and `bun` (Linux and Windows) for shells, `curl` / `wget`, recon commands (`whoami`, `id`, `uname`) and LOLBins. Severity is critical when the command line shows download-and-execute (`curl … | sh`), staging in `/tmp` or `/dev/shm`, `chmod +x`, `base64 -d`, `/dev/tcp/` reverse shells, encoded PowerShell, `DownloadString` / `IEX`, `AmsiInitFailed`, `xmrig` or `meshagent`; otherwise high.

## Data source requirements

- Macro `react2shell_child_process_exclusions`: tuning macro for known-good Node.js children; start with `dest="__none__"`
- CIM `Endpoint.Processes` data model, accelerated (the search uses `summariesonly=true`)

## Tuning notes

- CI runners and developer workstations legitimately run `node` that spawns shells during installs and builds; scope to production application servers or exclude build hosts via `react2shell_child_process_exclusions`.
- The `-e(nc|ncodedcommand)?\s` alternative in the critical regex also matches benign flags such as `set -e` and `grep -e`; review early critical hits.

## Response

1. Treat the Node.js host as compromised if exploitation indicators line up with a suspicious child process: capture process listings, network connections, and the application's environment variables
2. Rotate every secret the application process could read (cloud keys, DB credentials, API tokens)
3. Upgrade React (19.0.1 / 19.1.2 / 19.2.1 or later) and Next.js to a fixed release and redeploy

## References

- <https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components>
- <https://vercel.com/changelog/cve-2025-55182>
- <https://www.tenable.com/blog/react2shell-cve-2025-55182-react-server-components-rce>
- [MITRE ATT&CK T1059.004 — Command and Scripting Interpreter: Unix Shell](https://attack.mitre.org/techniques/T1059/004/)
- [MITRE ATT&CK T1059.001 — Command and Scripting Interpreter: PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1190 — Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
