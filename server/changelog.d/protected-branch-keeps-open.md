### Fixed: a finding fixed on the default branch stays open while a protected branch still has it

- A full scan of the default branch no longer resolves a repository finding that is still open on a protected branch (a release line that ships). It resolves once every counting branch (the default or a protected one; never by name) is fixed, through a clean command-bound run. The run counts the findings it kept open (`kept_open_on_branch`).
- A sighting on a protected branch reopens a finding a scan had closed as fixed; a feature-branch sighting, or a sighting of a finding a person closed, is still withheld.
- A CI upload's `coverage_type: full` is kept only for a push on the default branch or on a protected branch; any other branch, a pull request and a fork are treated as partial. A full scan of a protected branch marks only that branch's occurrences fixed.
- The finding detail lists `is_protected` and `resolved_at` per branch; new findings filter `fixed_on_default_open_on_protected=true` (fixed on the default branch, open on a protected branch).
- Docs: server/docs/architecture/branch-only-findings.md
