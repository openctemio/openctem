### Fixed: the person a finding is assigned to can see its details

- A person who sees a finding only because it is assigned to them can now also read its verification plan, comments, evidence notes, review flags, "Kept open" state, approval policy and duplicate candidates. Before, these answered "not found" although the finding itself and its possible status moves opened.
- Nothing else opens: not the asset, not its other findings, and no new change on the finding.
- Docs: server/docs/architecture/authorization-matrix.md (Data scope, "Being assigned grants view of the assigned item")
