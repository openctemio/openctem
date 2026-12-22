### Changed: "Assign to owners" falls back to the secondary owner, then the team

- A finding whose asset has no primary user owner goes to the secondary owner, then to the owning team (routed to the group owner, as assignment rules do), and only then stays unassigned. Suspended members, inactive groups, stakeholders and informed owners never take part.
- The findings that stay unassigned form the "No owner" list: the new findings filter `no_owner=true`, linked from the result. The result counts `secondary` and `to_team` as well.
- The owners of a page of findings are read in one query (was one per asset).
- No migration.
- Docs: server/docs/architecture/asset-ownership.md
