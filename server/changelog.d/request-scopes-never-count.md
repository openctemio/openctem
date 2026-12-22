### Security: findings of pull requests, forks and tags do not count while no default branch is known

- A finding seen only on a pull or merge request, a fork's run or a tag does not count for the organization, also when the repository's default branch is not known yet. The repository's own branches still count until it is known.
- Findings that already count stay as they are. A secret on a branch of the repository is still raised at once.
- Docs: server/docs/architecture/branch-only-findings.md
