### Added: suggested exceptions, priority rules and scope exclusions

- Adding an exception (suppression rule), a priority rule or a scope exclusion now opens the form with suggestions on top, as the other add-rule forms do: Use fills the form, nothing is saved until you save it.
- Exceptions repeat a decision your organization already made: a scanner rule with at least three findings you closed as false positive (or accepted as a risk) and none fixed, with how many open findings of that rule it would hide. There are no exception templates. The reason, the note and the approval are still yours.
- Scope exclusions suggest only what a person already marked as not ours in the asset list. There are no exclusion templates.
- Priority rules suggest P0 rules only (known exploited on a crown jewel or a public asset, likely exploited on a crown jewel), first with how many open findings each matches; a lower class could lower a finding, so none is suggested. Marked "Tighten".
- A suggestion an existing exception (pending, approved or rejected), exclusion or P0 rule already covers is left out. Counts cover only the findings and assets you may see.
- New read-only routes `GET /api/v1/rule-suggestions/{suppression,priority,scope-exclusion}`, gated by `findings:suppressions:read`, `ctem:priority_rules:read` (and the priority rules module) and `attack_surface:scope:read`.
- Docs: server/docs/architecture/rule-suggestions.md
