### Fixed: dependency results of branches and merge requests are stored

- Dependency scans of a lockfile with a package graph (npm and similar) were refused on every branch, tag and merge request except the default branch, so their findings were missing and the CI result said that the run cannot be judged. They are stored again, with the same package, fixed versions and dependency chain as on the default branch.
- When results of a run cannot be stored, the CI result says why and what to do, instead of a code or "the runner did not say why". A report refused by the platform itself has the new error code `not_storable`, and the server log has the cause.
- `GET /repositories/{id}/branches` says per branch whether its number of findings can be compared with the default branch's (`comparable`, `not_comparable_reason`).
- **Upgrade note:** refused results are not stored afterwards, because the results of those runs are already decided. Run the pipeline again for open merge requests and for the branches you follow.
- Docs: server/docs/architecture/ci-runner-identity.md
