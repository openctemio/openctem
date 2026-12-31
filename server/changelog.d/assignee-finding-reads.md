### Fixed: the person a finding is assigned to can work on it

- A person who sees a finding only because it is assigned to them now gets an answer for its details: verification plan, comments, evidence notes, review flags, "Kept open" state, approval policy and duplicate candidates. Before, these answered "not found" although the finding itself and its possible status moves opened.
- They can also change its status (one finding at a time, as they already could in bulk), ask for a false positive or an accepted risk, add evidence and react to comments. Their role still decides which moves.
- Being assigned never opens the asset or its other findings. Deleting, marking a duplicate, assigning, verifying and removing evidence still need the asset.
- Docs: server/docs/architecture/authorization-matrix.md (Data scope, "Being assigned grants view of the assigned item")
