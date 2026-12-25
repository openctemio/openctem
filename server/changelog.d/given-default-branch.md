### Fixed: the default branch given with a repository is used

- **A repository added from a code host has its default branch from the start.** The sync dialog, the sync of one or many repositories and the API stored the name for display only, so findings that were fixed there did not close until a scan or a person named the branch. It is now the repository's default branch, and one that was renamed at the code host is followed with the next sync.
- A default branch a person chose stays: neither the code host nor adding the repository again replaces it. The answer names the default branch in use.
- `POST /assets/repository` and `PUT /assets/{id}/repository` take `default_branch_source`. Send `code_host` when the name is what the code host reports; leave it out when you chose the branch. Any other value is refused.
- Each change of the default branch, also one with "Set default branch", is in the repository's history; one made with a repository request is in the audit log too.
- An empty `default_branch` in `PUT /assets/{id}/repository` changes nothing. It used to clear the name shown.
- **Upgrade note:** the upgrade itself changes no default branch and no finding. When somebody syncs a repository that had no default branch, or one only a report named, the code host's becomes the default. Its findings are judged on that branch from the next pipeline run: some may close and some may open again. A default branch a person chose stays. What names the default branch without anybody syncing (the GitHub webhook, the GitLab connection at a pipeline run, and the scheduled sync `SCM_SYNC_INTERVAL`, off by default) did so before this version and works as before.
- **For API clients:** one that passes on the code host's name should send `default_branch_source: "code_host"`; without it the name counts as a person's choice and a rename at the code host is not followed.
- Docs: server/docs/architecture/branch-only-findings.md ("Which branch is the default")
