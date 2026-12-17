### Behaviour change: one person decides false positives and accepted risks unless the organization asks for a second

- An organization that never saved a level on Settings > Approvals now has
  one person decide: anyone holding the approve permission marks a false
  positive or accepts a risk alone. The same applies to everything that
  follows those two levels: lowering a finding's severity, lowering an
  asset's exposure, criticality or crown-jewel flag, bulk dismissals, and
  accepting or dismissing a high or critical exposure or leaked credential
  (which used to ask a second person whatever the organization chose).
- A level the organization saved is kept exactly as saved, "Always"
  included. The default lives in code; nothing is written for organizations
  that never chose and there is no data migration.
- Unchanged floors: a person who owns the asset, a member without the
  approve permission, API keys, connected-app (MCP) tokens, suppression
  rules, group exceptions, imports and requests made by automation or AI
  still wait for a second person; lowering a saved level still waits 24
  hours and tells the approvers.
- Recorded instead: every decision made alone is audited with
  `decided_alone`, the rule (`fp_approval` or `accept_approval`) and its
  level (`policy`); exposure dispositions decided alone are audited High as
  `exposure.disposition_decided_alone`. The findings list has a new filter,
  "Decided by one person" (`decided_alone=true`). Settings > Approvals says
  when the default applies, and "Always" is no longer labelled
  "recommended".
- **Upgrade note:** on upgrade, organizations that never saved a
  false-positive or risk acceptance level on Settings > Approvals no longer
  ask a second person for false positives, risk acceptance, severity
  downgrades, asset risk lowering and high or critical exposure
  dispositions. Organizations that saved a level keep it. Requests already
  waiting stay pending for a second person (an approver may still decide
  them; the requester of a pending exposure disposition can now apply it
  alone). To ask a second person again, an owner or administrator opens
  Settings > Approvals > False positive (and Risk acceptance) and chooses
  "Always" or "Only for serious findings"
  (`PATCH /api/v1/organization/settings/finding-approvals` with
  `fp_approval` / `accept_approval`); raising takes effect at once.
- Docs: server/docs/architecture/finding-status-lifecycle.md
