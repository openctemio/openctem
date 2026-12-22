### Security: sensor scans keep a repository's package list on its default branch

- A sensor's scan of another branch leaves the repository's package list as it is. While no default branch is known, scans add packages and remove none.
- The ingest result says what was left out and why (`packages_not_recorded`, `packages_note`).
- A report can name a repository's first default branch, but never replaces one that is already set.
- Docs: server/docs/architecture/software-components.md
