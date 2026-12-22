### Security: scans keep a repository's package list on its default branch

- A sensor's scan of another branch leaves the repository's package list as it is.
- While nobody has named a repository's default branch, CI runs and sensor scans of its branches add packages to the list and remove none.
- The result of the scan or upload says what was left out and why (`packages_not_recorded`, `packages_note`).
- A report can name a repository's first default branch, but never replaces one that is already set.
- Docs: server/docs/architecture/software-components.md
