### Fixed: removed rights end at once also when a later step fails

- Taking a role from a member, or replacing their roles, clears their cached permissions as soon as the change is stored, before the service account keys they made are revoked.
- A team is no longer deleted or switched on or off when its member list cannot be read; the request fails and can be repeated.
- A team membership that reached its end date clears the member's cached permissions also when removing the membership failed.
- Docs: `server/docs/architecture/authorization-matrix.md` (team role bindings, freshness, the 5-minute limit)
