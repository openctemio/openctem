### Fixed: a repository scanned on another branch is no longer listed as never scanned

- CI/CD, Coverage: a repository whose default branch was not scanned, but another branch was, says where ("Scanned on master 3 days ago, default branch not known", or "Scanned on master 3 days ago, not on main, the default branch"). Only the capabilities of that scan read "Other branch"; the others stay "Never". The figures still count the default branch only, and the tile says so. `GET /ci/coverage` rows have `other_branch`.
- CI/CD, Pipelines: a pipeline without a result on the default branch shows the newest result of another branch or of a merge request, named as such ("Failing on master"), and its status is no longer green. `GET /ci/pipelines` rows have `other_gate`.
- `GET /repositories/{id}/branches`: a branch whose last run, or the default branch's, has no result yet is not `comparable` (`not_judged`, `default_not_judged`).
- Docs: server/docs/architecture/ci-runner-identity.md
