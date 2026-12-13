# React2Shell CVE-2025-55182: Vulnerable Asset Exposure

| Field | Value |
|---|---|
| **CVE** | CVE-2025-55182 |
| **Type** | Exposure / Vulnerability Management |
| **Status** | Production |
| **Platform** | Splunk |
| **Data Sources** | CIM Vulnerabilities data model (accelerated) |

> **Source pack:** This query is also `S3` in [cve_2025_55182_react2shell](../../../cve_packs/cve_2025_55182_react2shell/). Keep both copies in sync.

## What this shows

Lists hosts with scanner findings for CVE-2025-55182 or the Next.js duplicate CVE-2025-66478.

Returns hosts with vulnerability scanner findings for CVE-2025-55182 or CVE-2025-66478 (Next.js, later rejected as a duplicate), with first and last detection times.

## Prerequisites

- CIM `Vulnerabilities` data model, accelerated (the search uses `summariesonly=true`)

## How to use it

- Prioritise hosts that also appear in the exploit-attempt or child-process detections
- Re-run after patching to confirm remediation

## References

- <https://react.dev/blog/2025/12/03/critical-security-vulnerability-in-react-server-components>
- <https://vercel.com/changelog/cve-2025-55182>
- <https://www.tenable.com/blog/react2shell-cve-2025-55182-react-server-components-rce>
