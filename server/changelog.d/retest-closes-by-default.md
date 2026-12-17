### Behaviour change: a confirmed retest closes per the closing mode by default

- A retest that confirmed a fix now follows the organization's closing mode
  when the organization never saved its retest settings: under "auto" the
  finding is resolved (`fixed` / `retest`), under "review" it is proposed in
  Ready to close, under "off" it stays open. Before, it always waited for a
  person with `findings:verify`, although a confirmed retest is the strongest
  proof the platform has. Critical, P0 and KEV findings follow the closing
  mode's tier rule as for every other automatic close.
- `settings.retest.auto_resolve` is now absent until someone saves it; absent
  reads on. A saved `false` or `true` is kept exactly as saved.
- Migration `retest_auto_resolve_never_chosen` removes the stored
  `auto_resolve: false` that organization creation used to write, for every
  organization with no `tenant.retest_updated` audit entry (nobody ever saved
  the retest settings). Organizations that saved them keep their value. It
  reads the audit log once, writes no audit entry, runs in batches of 500,
  is safe to run again; its down changes nothing (the old value cannot be
  told apart from a choice afterwards). The API does not need to stop.
- **Upgrade note:** after the upgrade, organizations that never saved their
  retest settings close (auto mode) or propose (review mode) findings whose
  retest confirmed the fix. To keep every confirmed fix waiting for a person,
  save `auto_resolve: false` (`PUT /api/v1/organization/settings/retest`) or
  set the closing mode to "off" in Settings > Finding lifecycle.
- Docs: server/docs/architecture/continuous-retest.md
