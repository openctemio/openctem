### Added: suggested rules when you add a rule

- Clicking Add rule now opens the form with a short "Suggested" list on top: each line is one rule in plain words with a Use button that fills the form below. Nothing is saved until you review the form and save it.
- Suggestions come first from your organization's own data (production-like asset tags, crown jewels and high or critical assets for scan approval rules; the tags and asset groups of your assets for a team's scope rules, a tag that names the team first; the copyleft, weak copyleft and proprietary licenses your packages declare for the license policy), then from templates that fit most organizations. A rule an existing rule already covers is left out.
- Rules that hold or block something new read "Tighten: ...": they are offered, never presented as required, and nothing is applied on its own. Allow rules and anything that would lower a protection are never suggested.
- Shipped for scan approval rules, team scope rules and license policy rules; the other add-rule forms follow.
- New read-only routes `GET /api/v1/rule-suggestions/{scan-approval,group-scope,license-policy}`, gated by the read permission of each rule kind (`scans:read`, `team:groups:read`, `settings:read`). Counts cover only the assets the caller may list; another organization's data never appears.
- Docs: server/docs/architecture/rule-suggestions.md
