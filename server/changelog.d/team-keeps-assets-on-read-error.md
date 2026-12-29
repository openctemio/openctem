### Fixed: a team keeps its assets when one of its rules cannot be read

- When one rule that fills a team failed for a moment, the team lost every
  asset that rule gave until the next pass, up to 30 minutes later. Now nothing
  is removed in that pass, new assets are still added, and the next pass tries
  again.
- Saving a rule of a team, or running its rules by hand, no longer looks done
  when they could not all be applied: the answer is `503 TEAM_RULES_UNFINISHED`.
  The rule is saved; saving it again, or the next pass, applies it.
- Changing a tag of an asset took the asset away from teams that have it
  through an asset group, until the next pass. It no longer does.
- When removing an asset from a team fails, the members keep their access until
  the next pass removes it, at most 30 minutes later, and it is logged and counted.
- New metric `openctem_team_rule_failures_total`: worth an alert when it keeps
  rising.
- Docs: server/docs/architecture/access-control-rules.md
