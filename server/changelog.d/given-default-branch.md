### Fixed: the default branch given with a repository is used

- **A repository added from a code host has its default branch from the start.** The sync dialog, the sync of one or many repositories and the API stored the name for display only, so findings that were fixed there did not close until a scan or a person named the branch. It is now the repository's default branch, and one that was renamed at the code host is followed with the next sync.
- A default branch a person chose stays: neither the code host nor adding the repository again replaces it. The answer names the default branch in use.
- `POST /assets/repository` and `PUT /assets/{id}/repository` take `default_branch_source`. Send `code_host` when the name is what the code host reports; leave it out when you chose the branch. Any other value is refused.
- Each change of the default branch, also one with "Set default branch", is in the repository's history; one made with a repository request is in the audit log too.
- **Upgrade note:** repositories that exist are not changed. The next sync of a repository sets the code host's default branch when no person chose one. An API client that passes on the code host's name should send `default_branch_source: "code_host"`; without it the name counts as a person's choice and a rename at the code host is not followed.
- Docs: server/docs/architecture/branch-only-findings.md ("Which branch is the default")
