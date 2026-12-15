### Security: "All read" in the role editor selects view-only permissions only

- "All read" matched permission names, so one click also gave a role approve, fix-apply, evidence reveal and people and role management permissions, and counted them as reads. The API now classifies each permission (`view_only` on `GET /api/v1/permissions` and `/api/v1/permissions/modules`: a read that is not a secret read), and the role editor and role sheet select, colour and count reads from that classification only; a permission without it counts as a change.
- Roles saved before keep their permissions: review custom roles widened with "All read" (Settings > Roles shows each role's risk and areas).
- Docs: server/docs/architecture/authorization-matrix.md
