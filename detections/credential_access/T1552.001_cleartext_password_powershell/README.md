# T1552.001 — Cleartext Password in PowerShell Script

| Field | Value |
|---|---|
| **Tactic** | Credential Access |
| **Technique** | T1552.001 — Unsecured Credentials: Credentials In Files |
| **Severity** | Medium |
| **Confidence** | Medium |
| **Status** | Production |
| **SIEM** | Splunk |
| **Data Sources** | PowerShell Script Block Logging (Event ID 4104, `powershell_scriptblock` macro) |

## What this detects

Administrators frequently hardcode credentials into PowerShell scripts for automation — service account passwords, API keys, and tokens that then sit in cleartext on file shares, scheduled task directories, and admin workstations. Adversaries with file system access harvest these to escalate or move laterally.

This rule inspects Script Block Logging events originating from script files on disk (`Path=*`) and extracts credential values from four patterns:

| Pattern | Extracted field | Example |
|---|---|---|
| Credential-named variable assigned a string literal | `assigned_secret` | `$SvcPassword = 'Summer2026!'`, `$api_key = "abc123..."` |
| `ConvertTo-SecureString` with a string literal argument (before or after switches) | `securestring_secret` | `ConvertTo-SecureString 'P@ss' -AsPlainText -Force`, `ConvertTo-SecureString -AsPlainText -Force "P@ss"` |
| String literal piped into `ConvertTo-SecureString` | `piped_secret` | `'P@ss' \| ConvertTo-SecureString -AsPlainText -Force` |
| Username-named variable assigned a string literal (context only) | `UserInScript` | `$username = 'svc_backup'` |

Variable name matching covers `pass`, `password`, `passwd`, `pwd`, `cred`, `credential(s)`, `secret`, `api_key`/`apikey`, and `token` — including prefixed/suffixed forms such as `$adminPassword` or `$token_value`.

Extracted values are filtered to drop obvious non-secrets: variable references (`$...`), URLs, drive paths, `changeme`, the literal `password`, masked values (`****`), and placeholder tokens (`<...>`). Results are aggregated per unique credential value so a single secret reused across many scripts or hosts surfaces as one row with its full spread.

## Data source requirements

- **PowerShell Script Block Logging** enabled via GPO: *Administrative Templates → Windows Components → Windows PowerShell → Turn on PowerShell Script Block Logging*
- `Microsoft-Windows-PowerShell/Operational` forwarded to Splunk, with the `Path` field extracted (populated only when the script block came from a file)
- Define the `powershell_scriptblock` macro to point to your PowerShell index and Event ID 4104, e.g. `index=<your_index> EventCode=4104`
- Define the `powershell_cred_allowlist` macro (see Tuning notes) — the search will fail to parse if the macro does not exist

> **Coverage note:** Script Block Logging records scripts when they are *executed*. A script containing credentials that sits on disk but is never run will not be detected by this rule; pair with periodic file share content scanning for full at-rest coverage.

## Tuning notes

**Macro setup:** Create both macros before deploying: *Settings → Advanced Search → Search macros → New*. If you have no exclusions yet, define `powershell_cred_allowlist` as a never-matching placeholder (e.g. `Path="__none__"`) so `NOT` excludes nothing.

**Allowlist:** The primary FP source is vendor and default scripts that ship with example credentials or login directions in comments. Add their paths to `powershell_cred_allowlist` rather than editing the search.

**Sensitive output:** The alert results contain the recovered credential in cleartext (`ClearTextPassword`). Restrict who can view the saved search results and any notable events or tickets generated from it, and consider masking the value in downstream alert actions.

**Schedule:** Runs once daily. Hardcoded credentials are a standing exposure rather than an in-progress attack, so near-real-time alerting adds noise without improving response.

## Response

1. Treat every `ClearTextPassword` value as compromised — rotate the credential regardless of whether misuse is observed
2. Identify the owning account using `accounts_in_script`; check where else that account is privileged (service accounts are commonly over-permissioned)
3. Review `scripts` and `hosts` to locate every copy of the file, including file shares and backups, and remove the hardcoded value
4. Search authentication logs (Event IDs 4624/4625/4648) for the affected account from unexpected sources since `first_seen`
5. If `executed_by` includes users who should not have access to the script, investigate how they obtained it
6. Work with the script owner to migrate to a secure alternative — SecretManagement vault, gMSA, or a credential retrieved at runtime from a PAM solution

## References

- [MITRE ATT&CK T1552.001 — Unsecured Credentials: Credentials In Files](https://attack.mitre.org/techniques/T1552/001/)
- [Microsoft Learn — about_Logging_Windows](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_logging_windows)
