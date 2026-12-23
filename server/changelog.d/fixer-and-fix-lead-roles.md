### Added: Fixer and Fix lead, built-in roles for the people who fix findings

- **Fixer** sees the findings assigned to them and those of their team's assets, starts a fix, marks it applied, comments and asks security for a decision. It cannot close, verify, dismiss, re-score, assign or delete a finding, and has no access to scans, sensors, integrations, members or settings.
- **Fix lead** also assigns findings and plans remediation tasks.
- Both are team roles: choose them for a member, in an invitation or in a directory group mapping. Fixer can also be the default role of an SSO provider and of a verified domain. No existing member, invitation or default changes.
- New permission `findings:request`: request a false positive or a risk acceptance without the right to edit findings. `findings:write` includes it.
- `PATCH /api/v1/findings/{id}/status` also accepts `findings:fix_apply` alone, for starting and claiming one's own fix.
- Migrations `fixer_roles` (roles, permission, wider role checks) and `fixer_roles_validate`; no member or organization data changes.
- Docs: server/docs/architecture/authorization-matrix.md
