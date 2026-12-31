### Security: platform administrators can turn a sign-in connection off at once

- When an organization's directory may be taken over, a platform administrator with the sign-in
  permission can turn one connection off without waiting for an owner. The console shows first how
  many people are signed out, how many may be left without a way in, and how many owners still get
  in. Sessions started with that connection, or with one that was removed, end at once. It needs a reason and a fresh code, is
  recorded in both audit logs, and every owner is told. The organization's log says "platform
  administrator", not who; the platform's own log does.
- The organization stays locked until the platform administrator unlocks it: nobody can add or
  turn on a connection, or approve such a change (409 `SSO_LOCKED`). An organization with no
  connection that is on can be locked by itself. Unlocking names the lock it removes.
- Directory provisioning (SCIM) pauses while an organization is locked: every request is answered
  503 with `Retry-After`, so the directory tries again after unlocking. The directory sync page says that it is paused.
- Saving a connection, or approving a waiting change, turns the connection on only when that is part
  of the change. The summary of a waiting SAML change says when the connection stays off.
  Turning a connection off, or removing it, also closes its changes that wait for an owner. The
  owners' page and the console show them for 7 days with the reason.
- The owners' page and the console describe a waiting change in the reader's language.
- **Upgrade note:** the migration adds the table `tenant_sso_locks` and the empty columns
  `sessions.idp_connection_id` and `sso_pending_changes.closed_reason`. The API does not need to stop. Sessions opened before the upgrade
  do not know their connection, so they end with any connection of their organization. Finish the
  update of every API instance before you rely on the lock, and do not turn a connection off
  without the lock while the update runs. An instance of the older version can still turn a
  connection on: after the update, the console names it on a locked organization; turn it off again.
- Docs: server/docs/architecture/sso-authentication.md
