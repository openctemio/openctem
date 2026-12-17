### Behaviour change: suppression rules follow the approval levels

- A suppression rule now follows Settings > Approvals like a decision on one
  finding: the "False positive" level for a false-positive rule, the "Risk
  acceptance" level for an accepted-risk or won't-fix rule, judged on the
  worst open finding the rule matches. Where the level lets you decide alone
  (you may approve suppression rules, you own no matched asset, the rule was
  not made by automation or an AI agent), your rule is approved at once and
  applies to the matching findings, recorded as decided alone. Before, every
  rule waited for another person.
- An organization tier set for rules above the platform default still asks
  for a second person. The sole owner's own approval keeps its reason and
  authenticator code. Rules made by automation always wait for a person.
- Migration `suppression_rules_single_tier` widens the rule's required
  approvals check to allow 0 (added NOT VALID; existing rows unchanged).
- **Upgrade note:** organizations whose levels ask for a second person
  ("Always", or "Only for serious findings" on a serious match) see no
  change. To have every rule wait for a second person again: Settings >
  Approvals, set "False positive" and "Risk acceptance" to "Always".
- Docs: server/docs/architecture/suppression-rules.md
