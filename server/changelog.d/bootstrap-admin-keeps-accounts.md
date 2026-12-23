### Fixed: replacing an administrator on the server keeps the account and everything it wrote

- `bootstrap-admin -force` and `-force-backup` replace the administrator entry and no longer delete the sign-in account. An account used only for the console gets a new temporary password. A person's own account (one that belongs or belonged to an organization, or was promoted) keeps its password, two-step sign-in, sessions, memberships and records; only the console second factor is set up again.
- Before it asks for confirmation, the command says what it replaces and what it keeps. The audit entry says whether the sign-in account was reset or left unchanged.
- Docs: server/docs/architecture/platform-console.md
