# Contributing

## Adding a new detection

1. Copy `templates/rule_template.yml` into the correct tactic folder under `detections/`
2. Name the folder `TXXXX.YYY_short_descriptive_name` (lowercase, underscores)
3. Generate a UUID for the `id` field — any UUID v4 generator works
4. Fill in both `rule.yml` and `README.md` before marking status `production`

## Adding a CVE pack

Use a pack instead of a single rule when one vulnerability needs several related queries (detections, hunts, exposure checks), or both Splunk and Defender versions.

1. Create `cve_packs/cve_YYYY_NNNNN_short_name/` (lowercase, underscores)
2. Put each query in its own file: `splunk/s<n>_short_name.spl` or `kql/k<n>_short_name.kql`. Query files contain only the query, so they can be pasted directly. Notes go in the README.
3. Copy `templates/pack_template.yml` to `pack.yml`. Add one `queries` entry per file, with its `type` (`detection` | `hunt` | `exposure`), MITRE mapping, severity, and schedule.
4. Mark queries whose telemetry isn't onboarded yet with `deployable: false`
5. Write `README.md` with the vulnerability background, affected and fixed versions, prerequisites, a query index, and response steps
6. Give every pack query a standalone copy in the normal location:
   - Detections go in `detections/<tactic>/T<id>_<name>/` (`rule.yml` + `README.md`)
   - Hunts go in `hunts/<name>/` (`hunt.yml` + `README.md`)
   - Exposure queries go in `detections/exposure/<name>/` (`rule.yml` with `type: exposure` + `README.md`)
   - Suffix Defender versions with `_mde`, and Sentinel versions with `_sentinel`
7. Link the two copies: set `standalone:` on the pack entry, and `source_pack: "cve_packs/<pack>#<query id>"` in the standalone YAML

## Keeping packs and standalone copies in sync

A query in a pack and its standalone copy must stay identical. When you change one, update the other in the same commit. `source_pack` (in the standalone YAML) and `standalone` (in `pack.yml`) point at each other.

## Folder naming

Tactic folders follow MITRE ATT&CK tactic names:

```
initial_access / execution / persistence / privilege_escalation /
defense_evasion / credential_access / discovery / lateral_movement /
collection / exfiltration / command_and_control / impact
```

## Rule status lifecycle

| Status | Meaning |
|---|---|
| `draft` | Written but not yet tested in a live environment |
| `test` | Running in test/dev; tuning in progress |
| `production` | Validated, tuned, and running in production |

## Sanitization checklist

Before committing:

- [ ] No real hostnames, usernames, or IP addresses in SPL or tuning notes
- [ ] No internal index names that reveal environment topology
- [ ] Sandbox report URLs replaced with public references where possible
- [ ] UUIDs are freshly generated (not reused from another rule)
