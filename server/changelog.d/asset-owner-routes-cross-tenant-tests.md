### Changed: the asset owner routes have cross-tenant tests

- Reading, re-typing or removing an owner of another organization's asset, or listing its access grants, answers 404 and leaves the rows unchanged; a test now holds this for every owner route, including an owner id sent through one of the caller's own assets. No behaviour change.
- Docs: none (tests only)
