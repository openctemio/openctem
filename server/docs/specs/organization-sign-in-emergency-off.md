# Stopping an organization's sign-in connection in an emergency

- Status: Building
- Design: [sso-authentication.md](../architecture/sso-authentication.md)

## Problem

When an organization's directory is taken over, whoever controls it can sign in as any
member. A platform administrator can only propose a change that an owner approves, or delete the
connection, which loses its settings. Neither ends the sessions that are already open, and an
owner whose account is taken over can connect it again.

Solved when a platform administrator can stop one connection at once, knows before the click
what it does to people, and nobody in the organization can undo it while it is locked.

## Requirements

- **R1.** A platform administrator turns one connection off (OpenID Connect or SAML) with a
  reason and a fresh code. It takes effect at once, needs no owner, and deletes nothing.
- **R2.** It is allowed for the last working connection too, also while the organization
  requires single sign-on.
- **R3.** Every open session that this connection started ends in the same act, with its
  refresh tokens. A session whose connection is not known ends too when the organization's
  sign-on started it. Password, social and other organizations' sessions stay.
- **R4.** A sign-in in progress when the connection is turned off opens no session.
- **R5.** Before the click the server says, for this organization: how many people are signed out
  now, how many may be left without a way in, and how many owners of how many can still get
  in. The numbers follow the choice in R8. The answer repeats them, with the people really
  signed out. When counting fails, turning off still works.
- **R6.** The organization is locked unless the request says otherwise. While it is locked
  nobody can add, change or turn on any of its connections, approve such a change, or turn
  "Require single sign-on" on: 409 `SSO_LOCKED`, and nothing changes. Not an owner, and not a
  platform administrator before unlocking. A new, identical connection is refused too.
- **R7.** While it is locked, removing a connection, rejecting a change, reading, and
  turning "Require single sign-on" off work.
- **R8.** The same act can stop requiring single sign-on, so members can use their
  passwords. If that part fails, the connection stays off and the answer says so.
- **R9.** Only a platform administrator unlocks, with a reason and a fresh code. Unlocking
  turns nothing on. Turning off a second connection without a lock does not unlock.
- **R10.** Both are in both audit logs. Every active owner is told, with the reason. The
  settings page of the owners shows when and why, not who. The organization's audit log has
  the administrator's address.
- **R11.** Asking again for a connection that is already off is not an error: it ends what is
  still open and can add the lock.

- **R12.** While the organization is locked, a session of its sign-on works only when it names
  a connection that is on. So a session that an API instance of an older version opened or
  revived during an update ends at its next check by an updated one. Unlocking ends what is
  left of them.

## Acceptance scenarios

1. **A directory is taken over** (R1, R2, R3, R6)
   - Given an organization that requires single sign-on and has one connection
   - When a platform administrator turns it off without saying anything about the lock
   - Then it is off, its sessions are over, the organization is locked, and its settings remain
2. **An owner turns it on again** (R6)
   - Given a locked organization
   - When an owner turns the connection on, adds an identical one, or approves a waiting change
   - Then each is refused with `SSO_LOCKED`, and the change still waits
3. **In progress** (R4)
   - Given a member at the provider's page
   - When the connection is turned off and the member comes back
   - Then no session opens
4. **Two connections** (R3)
   - Given members signed in through each of two connections
   - When one is turned off
   - Then only its members are signed out
5. **Members need their passwords** (R7, R8)
   - Given a locked organization that requires single sign-on
   - When requiring it is stopped
   - Then it is stopped, and cannot be turned on again while locked
6. **Unlock** (R9)
   - Given a locked organization
   - When a platform administrator unlocks it
   - Then the connection is still off, and it can be turned on again
7. **Not allowed** (R1, R9)
   - Given a read-only administrator, or one without a fresh code or a reason
   - When they turn it off or unlock
   - Then it is refused and nothing changes

## Permissions and isolation

- Who may do it: `platform.tenants.sso.write`, with a code entered for this act. Reading the
  numbers: `platform.tenants.read`; they carry no names.
- Another organization: the connection is looked up within the organization in the address;
  another one's answers not found. Sessions end only where this organization's sign-on
  started them.
- What could be abused, and what stops it: an owner or a taken-over owner account undoing it
  (R6, checked in the same transaction as each write); a sign-in slipping through (R4); an
  administrator stopping an organization unseen (R10); a stolen console session (fresh code).
- Audit: `sso.connection_turned_off` and `sso.unlocked` in the organization's log, critical and
  high; `organization.sso_connection_turned_off` and `organization.sso_unlocked`, critical, in the
  platform's, each with the reason.

## Data

- New table `tenant_sso_locks`: one row per locked organization, with reason, administrator and
  time. New column `sessions.idp_connection_id`, empty on existing sessions, which therefore
  end with any connection of their organization (R3).
- An older server during a rolling update does not know the lock, so it can still let an owner
  turn a connection on, and it writes no connection id on a session: finish the update before
  relying on the lock. Its sessions do not outlive the update (R12); a member who signed in
  through another connection there signs in again. Without the lock, R12 does not apply. Going back drops both; a lock is then lost,
  a connection that is off stays off.

## Interface

- `GET /api/v1/admin/tenants/{id}/sso/connections/{connection_id}/turn-off`: the numbers, with
  `?stop_requiring=true` for R8.
- `POST` on the same address: `reason`, `locked` (missing means true), `stop_requiring`.
- `POST /api/v1/admin/tenants/{id}/sso/unlock`: `reason`.
- `GET /api/v1/admin/tenants/{id}/sso/lock`: whether it is locked, when, why and by whom. The
  owners' list of waiting changes has `lock` with when and why, never who.
- Console: "Turn off now" on each connection that is on, the numbers and the choice in the
  dialog, "Locked" with "Unlock" above the connections.
- Notice to the owners: what was turned off, the reason, and "You can still sign in with your
  email and password." only to an owner for whom it is true.

## Out of scope

- API keys and connected AI applications: they keep working, and the dialog says so.
  Suspending the organization stops everything. The dialog gives no number of those made in
  sessions of the connection: neither records the session it was made in.
- Ending the sessions of a connection that an owner turns off or removes.
- The owners' own sign-in page, which shows the lock when it ships.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R11 | `internal/infra/postgres`: `TestEmergencyOff_EndsItsSessionsOnly` |
| R4 | `internal/infra/postgres`: `TestEmergencyOff_SignInInProgress` |
| R12 | `internal/infra/postgres`: `TestEmergencyOff_SessionOfAnOlderInstance` |
| R6, R7, R9 | `internal/infra/postgres`: `TestEmergencyOff_LockedRefusesOwner`, `TestEmergencyOff_LockedRefusesNewConnection` |
| R7 | `internal/infra/postgres`: `TestLocked_OwnerMayStopRequiring` |
| R5, R8, R10 | `internal/app/signinlock`: `TestTurnOff_*`, `TestUnlock_*` |
| R3, R4 | `internal/app/auth`: `TestFederatedSession_KnowsItsConnection` |
| R10 | `internal/app/auth`: `TestConnectionChanged_SaysWhyAndHowToGetIn` |
| R6 | `internal/infra/http/handler`: `TestLocked_AnswersConflict` |
| R1, R5, R6, R9 | `internal/infra/http/routes`: `TestEmergencyOff_CountsAndDefaultsToLocked` |
| Console | `turn-off-connection.test.tsx`, `sso-change-approvals.test.tsx` |
