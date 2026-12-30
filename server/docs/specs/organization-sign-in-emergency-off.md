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
  refresh tokens. A session of the organization's sign-on ends too when it does not say which
  connection started it, or names one that was removed. When the organization is locked with
  it, so do the sessions of every other connection that is off. Password, social and other
  organizations' sessions stay.
- **R4.** A sign-in in progress when the connection is turned off opens no session, also when it
  is at the account's own second factor. It makes no account and no member either when the
  connection is off before those are written; see Data for the moment that remains.
- **R5.** Before the click the server says, for this organization: how many people are signed out
  now, how many may be left without a way in, and how many owners of how many can still get
  in. The numbers follow the choices in R6 and R8. The answer repeats them, with the people
  really signed out. When counting fails, turning off still works.
- **R6.** The organization is locked unless the request says otherwise. While it is locked
  nobody can add, change or turn on any of its connections, approve such a change, or turn
  "Require single sign-on" on: 409 `SSO_LOCKED`, and nothing changes. Not an owner, and not a
  platform administrator before unlocking. A new, identical connection is refused too.
- **R7.** While it is locked, removing a connection, rejecting a change, reading, and
  turning "Require single sign-on" off work.
- **R8.** The same act can stop requiring single sign-on, so members can use their
  passwords. If that part fails, the connection stays off and the answer says so.
- **R9.** Only a platform administrator unlocks, with a reason and a fresh code. Unlocking
  turns nothing on. Turning off a second connection without a lock does not unlock. The request
  names the lock it saw (`locked_at`): when the organization was locked again meanwhile, it is
  refused with 409 and the lock stays. The dialog names the lock that was there when it opened.
- **R10.** Both are in both audit logs. Every active owner is told, with the reason. The
  settings page of the owners shows when and why, not who. The organization's audit log says
  "platform administrator", without e-mail address, IP address or browser, also for the changed
  requirement (R8). The platform's own log keeps all of them.
- **R11.** Asking again for a connection that is already off is not an error: it ends what is
  still open and can add the lock.
- **R12.** While the organization is locked, a session of its sign-on works only when it names
  a connection that is on. So a session that an API instance of an older version opened or
  revived during an update ends at its next renewal by an updated one: an access token it
  already has works up to its end (15 minutes by default). It confirms no sensitive action
  meanwhile, is not in the person's list of sessions, and signing out of it ends its access
  token at once. Unlocking ends what is left of them.
- **R13.** An organization with no connection that is on can be locked by itself, with the same
  right, reason, fresh code, logs and notice. It ends the sessions R3 names. While a
  connection is on the answer is 409: turn that one off instead.
- **R14.** Directory provisioning pauses while the organization is locked: every request with its
  provisioning token, reading included, is answered 503 with `Retry-After` in the form of the
  provisioning standard, so a healthy directory tries again after unlocking. The same when the
  lock cannot be read. Other organizations are not affected. The page where the organization
  manages its provisioning tokens says that it is paused and since when. Administrators read it
  too, so it has no reason. It and the notice on the owners' page say that people who leave are
  not removed automatically meanwhile. Tokens and group roles can still be changed.
- **R15.** Saving a connection, or approving a change, turns it on or off only when that is part
  of the change. A save that was read, or a change that was proposed, before the connection was
  turned off and is written after it leaves it off. The summary an owner reads before approving
  says so: it never reads as if the connection were turned on. The console says that a connection
  is to be on or off only when the person changed that.
- **R17.** Turning a connection off closes its changes that wait for an owner, in the same act: one
  of them could turn it on again. Removing a connection closes them too. The owners' page of
  waiting changes and the console show such a change for 7 days with the reason, unless a newer
  change of the same connection exists. An edit of a SAML connection that is gone is refused; it
  does not bring the connection back.
- **R16.** The console warns while the organization is locked and has a connection that was turned
  on after it was locked, and names it. Only an API instance of an older version can do that.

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
7. **The connection was removed first** (R3, R13)
   - Given people signed in through a connection that was removed, and no other connection
   - When a platform administrator locks the sign-in setup
   - Then those sessions are over and nobody can add a connection
8. **The directory keeps sending** (R14)
   - Given a locked organization and its provisioning token
   - When the directory reads or changes people or groups
   - Then it is told to try again later, and nothing changes
9. **Not allowed** (R1, R9, R13)
   - Given a read-only administrator, or one without a fresh code or a reason
   - When they turn it off, lock or unlock
   - Then it is refused and nothing changes

10. **An older change waits** (R15, R17)
    - Given a change of the connection that waits for an owner
    - When the connection is turned off
    - Then the change can no longer be approved, and the owner and the administrator who proposed
      it read that it was closed because the connection was turned off

## Permissions and isolation

- Who may do it: `platform.tenants.sso.write`, with a code entered for this act. Reading the
  numbers: `platform.tenants.read`; they carry no names.
- Another organization: the connection is looked up within the organization in the address;
  another one's answers not found. Sessions end only where this organization's sign-on
  started them.
- What could be abused, and what stops it: an owner or a taken-over owner account undoing it
  (R6, checked in the same transaction as each write); a sign-in slipping through (R4); whoever
  controls the directory changing members through provisioning (R14); an
  administrator stopping an organization unseen (R10); a stolen console session (fresh code).
- Audit: `sso.connection_turned_off`, `sso.locked` and `sso.unlocked` in the organization's log,
  the first two critical, the last high; `organization.sso_connection_turned_off`,
  `organization.sso_locked` and `organization.sso_unlocked`, critical, in the platform's, each with
  the reason.

## Data

- New table `tenant_sso_locks`: one row per locked organization, with reason, administrator,
  time, and the connections that stayed on when it was locked (R16). New column
  `sessions.idp_connection_id`, empty on existing sessions, which therefore end with any
  connection of their organization (R3).
- New column `sso_pending_changes.closed_reason`, empty on every existing change (R17). The status
  of such a change is `superseded`, which an older server knows.
- An older server during a rolling update does not know the lock, so it can still let an owner
  turn a connection on, and it writes no connection id on a session: finish the update before
  relying on the lock. Its sessions do not outlive the update (R12); a member who signed in
  through another connection there signs in again. A connection it turned on stays on after the
  update; the console says so (R16), and turning it off again ends it. Without the lock, R12 does
  not apply: keep the lock while an update runs. Going back drops both; a lock is then lost,
  a connection that is off stays off.

- The connection is checked again right before an account, an identity link or a member is
  written for a sign-in (R4). Turned off between that check and the write, the person gets no
  session but may have become a member. They get in only when the organization's sign-in is on
  again, and an owner sees and can remove them.

## Interface

- `GET /api/v1/admin/tenants/{id}/sso/connections/{connection_id}/turn-off`: the numbers, with
  `?stop_requiring=true` for R8 and `?locked=false` for a stop without the lock.
- `POST` on the same address: `reason`, `locked` (missing means true), `stop_requiring`.
- `POST /api/v1/admin/tenants/{id}/sso/lock`: `reason` (R13). Answers with the number of people
  signed out.
- `POST /api/v1/admin/tenants/{id}/sso/unlock`: `reason` and `locked_at`, the `at` of the lock.
- `GET /api/v1/admin/tenants/{id}/sso/lock`: whether it is locked, when, why and by whom, and
  `turned_on_since` (R16). The
  owners' list of waiting changes has `lock` with when and why, never who, and `closed` (R17).
- `PUT /api/v1/admin/tenants/{id}/sso/saml` takes `enabled_unchanged`: true keeps the connection
  on or off as it is, whatever `enabled` says (R15). An older server ignores it.
- `GET /api/v1/scim-tokens` has `paused_since` while it is locked (R14).
- Console: "Turn off now" on each connection that is on, the numbers and the choice in the
  dialog, "Locked" with "Unlock" above the connections. "Lock sign-in setup" in the same place
  when no connection is on. The dialogs say that directory provisioning pauses while locked.
  The dialog that removes a connection says that sessions already open continue.
- Notice to the owners: what was turned off, the reason, and "You can still sign in with your
  email and password." only to an owner for whom it is true.

## Out of scope

- API keys and connected AI applications: they keep working, and the dialog says so.
  Suspending the organization stops everything. The dialog gives no number of those made in
  sessions of the connection: neither records the session it was made in.
- Ending the sessions of a connection at the moment somebody removes it, or turns it off the
  usual way. The dialog says that they continue; R3 and R13 end them later.
- Counting the provisioning requests that were refused.
- The owners' own sign-in page, which shows the lock when it ships.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R11 | `internal/infra/postgres`: `TestEmergencyOff_EndsItsSessionsOnly` |
| R4 | `internal/infra/postgres`: `TestEmergencyOff_SignInInProgress` |
| R4 | `internal/infra/postgres`: `TestContinuedSession_NotAfterTurnOff`; `internal/app/auth`: `TestTurnedOffDuringSignIn_LeavesNothingBehind`; `tests/unit`: `TestSSOOwnFactor_CodeRules` |
| R3, R5 | `internal/infra/postgres`: `TestEmergencyOff_EndsSessionsOfARemovedConnection`, `TestEmergencyOff_LockEndsSessionsOfConnectionsThatAreOff` |
| R12 | `internal/infra/postgres`: `TestEmergencyOff_SessionOfAnOlderInstance`, `TestEndedByLock_ConfirmsNothing`; `tests/unit`: `TestEndedSession_SigningOutStillCutsItsTokens` |
| R9 | `internal/infra/postgres`: `TestUnlock_OnlyTheLockItSaw` |
| R13 | `internal/infra/postgres`: `TestLockByItself`; `internal/app/signinlock`: `TestLockNow_*` |
| R14 | `internal/infra/http/routes`: `TestLockedOrganization_ProvisioningPauses`; `internal/infra/http/handler`: `TestSCIMTokenHandler_ListSaysProvisioningIsPaused`; `internal/infra/http/middleware`: `TestSCIMLockGate` |
| R15 | `internal/infra/postgres`: `TestSaveReadBeforeTurnOff_LeavesItOff`; `internal/app/auth`: `TestWaitingChange_LeavesTheConnectionOff`, `TestWaitingSAMLChange_SaysTheConnectionStaysOff` |
| R17 | `internal/infra/postgres`: `TestTurnOff_ClosesItsWaitingChanges`, `TestTurnOff_ApprovedAtTheSameTime`, `TestRemovedConnection_ClosesItsWaitingChanges`; `pkg/domain/ssochange`: `TestRecentlyClosed`; `internal/infra/http/handler`: `TestRemovedSAML_EditIsRefused` |
| R16 | `internal/infra/postgres`: `TestLocked_NamesWhatWasTurnedOnSince` |
| R6, R7, R9 | `internal/infra/postgres`: `TestEmergencyOff_LockedRefusesOwner`, `TestEmergencyOff_LockedRefusesNewConnection` |
| R7 | `internal/infra/postgres`: `TestLocked_OwnerMayStopRequiring` |
| R5, R8, R10 | `internal/app/signinlock`: `TestTurnOff_*`, `TestUnlock_*`, `TestLockNow_*` |
| R3, R4 | `internal/app/auth`: `TestFederatedSession_KnowsItsConnection` |
| R10 | `internal/app/auth`: `TestConnectionChanged_SaysWhyAndHowToGetIn` |
| R6 | `internal/infra/http/handler`: `TestLocked_AnswersConflict` |
| R1, R5, R6, R9, R10 | `internal/infra/http/routes`: `TestEmergencyOff_CountsAndDefaultsToLocked`, `TestLockSetup_RightsAndRefusals` |
| Console and web | `sso-pending-approval.test.tsx`, `sso-guided-setup.test.tsx`, `turn-off-connection.test.tsx`, `sso-change-approvals.test.tsx`, `scim-tokens-page.test.tsx` |
