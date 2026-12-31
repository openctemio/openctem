### Fixed: the person a finding is assigned to can work on it

- A person who sees a finding only because it is assigned to them now gets an answer for its details: verification plan, comments, evidence notes, review flags, "Kept open" state, approval policy and duplicate candidates. Before, these answered "not found" although the finding itself and its possible status moves opened.
- They can also change its status (one finding at a time, as they already could in bulk), ask for a false positive or an accepted risk (also in bulk dismiss), add evidence, react to comments and edit or delete their own comment. Their role still decides which moves.
- Being assigned never opens the asset or its other findings. Deleting, marking a duplicate, assigning, `POST /verify`, the verify and reject-fix actions, group approval and removing evidence still need the asset.
- Bulk dismiss: a finding held only as its assignee that needs a second person is left out as "needs an approver: ask on the finding itself" (`needs_own_request`), because a group approval needs the asset.
- Docs: server/docs/architecture/authorization-matrix.md (Data scope, "Being assigned grants view of the assigned item")
