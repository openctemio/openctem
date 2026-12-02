### Fixed: a finding fixed on the default branch stays open while a protected branch still has it

- A full scan of the default branch no longer resolves a repository finding that is still open on a protected branch (a release line that ships). It resolves once every counting branch (the default or a protected one; never by name) is fixed. The run counts the findings it kept open (`kept_open_on_branch`).
- A sighting on a protected branch reopens a finding a scan had closed as fixed; a feature-branch sighting, or a sighting of a finding a person closed, is still withheld. A finding seen only on a protected branch is not closed automatically.
- The finding detail lists each branch's state (`open`, `fixed`, `not_scanned`), `is_protected` and `resolved_at`; new findings filter `fixed_on_default_open_on_protected=true` (the backport list).
- Docs: server/docs/architecture/branch-only-findings.md

### Behaviour change: a judged CI run closes what it proved fixed; an unbound report marks no branch fixed

- A CI run closes findings when it is OIDC-verified, a push of the default or a protected branch, every report an explicitly full scan that dropped nothing, no scanner failed and every upload applied, and the finding's last sighting was the same tool and pipeline. The blinding guard holds a mass close for review; the organization's closing mode still decides. Migration `20261202045211_ci_runs_coverage_gaps` (a column with a constant default, no rewrite).
- A CI upload's `coverage_type: full` is kept only for a push on the default branch or a protected branch; any other branch, a pull request and a fork are treated as partial. A CI run marks its branch's occurrences fixed when it is judged, not on upload.
- An unbound (warn mode) sensor report no longer marks any branch occurrence fixed, whatever coverage it claims.
- Docs: server/docs/architecture/shift-left-ci-scanning.md

### Added: branch status setting

- Settings, Findings and assets, Branch status: after how many days (1 to 365, default 30) an open branch occurrence reads "not scanned since <date>" on the finding page. `GET/PUT /api/v1/organization/settings/branch-state` (`settings:read`; changing it needs `settings:write` and the owner or administrator role), audited.
- Docs: server/docs/architecture/branch-only-findings.md
