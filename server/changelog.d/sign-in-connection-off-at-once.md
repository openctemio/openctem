### Security: platform administrators can turn a sign-in connection off at once

- When an organization's directory may be taken over, a platform administrator with the sign-in
  permission can turn one connection off without waiting for an owner. The console shows first how
  many people are signed out, how many may be left without a way in, and how many owners still get
  in. Sessions started with that connection end at once. It needs a reason and a fresh code, is
  recorded in both audit logs, and every owner is told.
- The organization stays locked until the platform administrator unlocks it: nobody can add or
  turn on a connection, or approve such a change (409 `SSO_LOCKED`).
- **Upgrade note:** the migration adds the table `tenant_sso_locks` and the empty column
  `sessions.idp_connection_id`. The API does not need to stop. Sessions opened before the upgrade
  do not know their connection, so they end with any connection of their organization. Finish the
  update of every API instance before you rely on the lock.
- Docs: server/docs/architecture/sso-authentication.md
