### Added: give a service account its roles and teams where you make it

- Open an account in **Settings, Service accounts** to see its roles and teams, how many assets it sees, and its keys. **Add role**, **Add to team** and **Remove** are there. After you create an account, this opens by itself.
- The lists hold only what a service account may have: no role with full access, no role with a right you do not have, no team that sees all assets.
- `POST` and `DELETE /api/v1/users/{userId}/roles` accept the built-in roles `viewer` and `fixer` for a service account. For people nothing changes: their built-in role is still changed on the Members page.
- Whoever may read service accounts can open one and see its roles and teams, without the buttons.
- Docs: server/docs/architecture/authorization-matrix.md, server/docs/architecture/security-overview.md, server/docs/how-to/give-a-team-access.md
