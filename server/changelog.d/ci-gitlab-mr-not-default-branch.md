### Fixed: a GitLab merge request pipeline never counts as a run of the default branch

- The ID token of a GitLab merge request pipeline (detached, merged results or merge train) names the merge request's source branch as its `ref`. A source branch named like the default branch (a fork's `main`, or a branch `main` merging into a release branch) made the run a default-branch run: its results became default-branch exposure, could close default-branch findings and could set the first baseline. Such a run now records on `merge-requests/source/<branch>` and is never a default-branch run; pushes to the default branch are unchanged.
- **Upgrade note:** runs stored before the fix keep their rows. If merge request pipelines from a branch named like the default branch ran before the upgrade, review the repository's findings closed by CI and its baseline under CI/CD.
- Docs: server/docs/architecture/ci-runner-identity.md (pull and merge request scope).
