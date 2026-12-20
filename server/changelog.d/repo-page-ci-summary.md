### Changed: repository page shows a CI/CD summary instead of scan switches that were never saved

- The repository Settings tab no longer shows the Auto scan, Scan on push and Scan on pull request switches or the branch pattern list: they were never saved, so changing them did nothing.
- A CI/CD card shows the last run (time and result), the gate setting in force (read-only) with a link to change it, and an Open in CI/CD link. It needs the CI read permission and shows only runs of repositories the caller may see.
- Docs: none (the docs site does not describe the removed switches; the card is a read-only view of existing CI data)
