### Security: a repository's package list follows its default branch

- CI runs of the default branch write the repository's package list. Runs of pull requests, tags, forks and other branches keep their packages on the run, and the upload's result lists them (`packages_kept_on_run`, `kept_packages`, `packages_note`).
- If a repository's default branch is not `main`, make sure OpenCTEM knows it: import the repository from its code host, or open its connection in CI/CD and set Default branch. Until then its runs do not update the package list, as they already do not count as default-branch runs in the merge check.
- Docs: server/docs/architecture/software-components.md
