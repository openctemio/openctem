### Changed: the organization reference of the sign-in lookup is encrypted

- `POST /api/v1/auth/discover` answers with an encrypted reference in `org`, different each time. References from the release before work until they expire (30 minutes). The lookup runs the same reads for every domain.
- During an update with several replicas, a page that got its reference from a new replica may not show the organization's button until every replica is new. The password form and the organization's own link work throughout.
- Docs: none (the page and its settings work as before)
