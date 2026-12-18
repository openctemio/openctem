### Behaviour change: vulnerability matching is on for older organizations too

- Organizations created before vulnerability matching shipped had it off
  until an administrator turned it on. Matching is now on for every
  organization that never saved Settings > Vulnerability matching, like a new
  one: matches that pass the policy (high and above by default; KEV and high
  EPSS always) become findings, the others stay listed on the asset.
- An absent `vuln_matching` section now reads the default (on). Migration
  `vuln_matching_never_chosen` sets `enabled` to true where it was stored as
  false and the organization has no `tenant.vuln_matching_updated` audit
  entry (nobody chose it); the rest of the section stays. It reads the audit
  log once, writes no audit entry, runs in batches of 500, is safe to run
  again; its down changes nothing. The API does not need to stop.
- **Upgrade note:** after the upgrade, older organizations that never saved
  the setting get findings from version matching on the next matching pass.
  Organizations that saved it keep their choice. To turn it off: Settings >
  Vulnerability matching, switch off "Create findings from version matches" and save.
- Docs: server/docs/architecture/vulnerability-matching.md
