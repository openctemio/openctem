### Changed: a service account's role is changed on its own page

- `PATCH /api/v1/tenants/{tenant}/members/{id}` answers 400 for a service account and for the account of an AI. Change a service account's roles in **Settings, Service accounts**. For people nothing changes.
- A directory group sync (SCIM) leaves service accounts as they are.
- Docs: server/docs/architecture/authorization-matrix.md
