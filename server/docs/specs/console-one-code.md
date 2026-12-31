# Fewer repeated codes and reasons in the platform console

- Status: Building
- Design: [platform-console.md](../architecture/platform-console.md)

## Problem

A platform administrator is asked for an authenticator code and a reason again
when the server would accept the change without them, or has just been given
both. Solved when every prompt that is left protects something.

## Requirements

- **R1.** The session answer says until when the step-up window is open
  (`step_up_until`), only while it is open and only to the session that asks.
- **R2.** A form whose route accepts that window shows no code field while it is
  open. A refusal shows the field and keeps everything typed. A form whose route
  needs a fresh proof always shows it.
- **R3.** The reason of a change starts with the reason given when unlocking and
  can be edited. The server still requires one.
- **R4.** A reason that an organization sees is always typed, never filled in.
- **R5.** Unlocking may name one action and its target. The console makes a
  random value of at least 128 bits for the dialog and sends it with the unlock.
  After the code is accepted and the audit record is written, the elevation and
  a confirmation of that action are stored together. The session keeps only the
  value's SHA-256 hash, and the audit log records the request with the value
  redacted.
- **R6.** Only these actions can be confirmed that way: `organization.suspend`,
  `organization.unsuspend`, `organization.owner_create`,
  `organization.owner_setup_link`, `platform_user.reset_link`,
  `platform_user.mark_verified` and `settings.email`. Any other action is refused
  and nothing is granted, not even the elevation.
- **R7.** The confirmation is spent once, within one minute, by that action on
  that target, sent with the same value (header `X-Admin-Confirm`, compared as a
  hash in constant time). A request without the value, or with another one, is
  refused and leaves the confirmation unspent.
- **R8.** The role being unlocked must hold the permission of the action. The
  console asks for no other role when it cannot read which roles hold it.
- **R9.** Locking, signing out and any newer confirmation drop it.
- **R10.** A security key confirms with one touch. The request for the key's
  challenge names the action, the target and the hash of the dialog's value, and
  the server keeps them with that challenge. The unlock that follows must name
  the same three. A touch for a plain unlock pays for a plain unlock only, and a
  confirmation that names nothing pays for no unlock. The key dialog names the
  unlock and the action.
- **R11.** A confirmation given with an unlock does not pay for an owner
  recovery, which goes through the same route as creating a first owner and asks
  for its own code.
- **R12.** A change to who is an administrator, what they hold or how they sign
  in asks for a fresh proof each time, never the step-up window. Ending a
  session, cancelling a pending promotion and renaming one's own key stay on
  the window.
- **R13.** A new administrator can be given a platform role in the same request
  with one proof. Both permissions and the role's second approval are checked,
  both acts are audited, and when the role cannot be given nobody is created.

**Why a wrong value does not spend the confirmation.** The value is 256 random
bits, so retrying cannot find it. Spending on a wrong value would let a request
that cannot use the confirmation destroy it, and the person would have to give
another code.

## Acceptance scenarios

1. **Inside the window** (R1, R2)
   - Given a session that typed a code two minutes ago
   - When a form of a window route opens
   - Then no code field is shown and the change is accepted
2. **The window ends first** (R2)
   - Given the same form left open past the window
   - When it is submitted
   - Then the server refuses, the field appears and the text is kept
3. **Suspend from a read-only session** (R5, R7)
   - Given a read-only session
   - When the person types one code and a reason in the suspend dialog
   - Then the session is unlocked and that organization is suspended
4. **Another target** (R7)
   - Given a confirmation for one organization
   - When another is suspended, or the same one twice, or after a minute
   - Then the server asks for a fresh code
5. **Without the dialog's value** (R7)
   - Given a confirmation made by one dialog
   - When the act arrives without the value or with another one
   - Then it is refused, and the dialog's own request is still accepted
6. **A key touch is for what it named** (R10)
   - Given a key touch for a plain unlock, or for one action
   - When the unlock names another action, target or dialog
   - Then the server asks for a confirmation again
7. **Owner recovery** (R11)
   - Given a confirmation for creating a first owner
   - When an owner recovery is sent with it
   - Then the server asks for its own code
8. **An excluded action** (R6, R8)
   - Given an unlock that names an excluded or unknown action, or a role without
     its permission
   - When it is sent
   - Then the answer is 400 and the session stays read-only

9. **Administrator acts** (R12)
   - Given a session that typed a code two minutes ago
   - When an administrator is changed, without a new code
   - Then the server asks for one
10. **New administrator with a role** (R13)
   - Given an owner who creates an administrator with a platform role
   - When the role waits for a second approval or the reason is missing
   - Then the request is refused and no administrator exists

## Permissions and isolation

- Who may do it: platform administrators, with the same permissions as before.
  No route changes its permission. The routes of R12 move from the step-up
  window to a fresh proof, and renaming a security key gains the window.
- Another organization: a confirmation names one target and cannot be spent on
  another. No new cross-organization read.
- What could be abused, and what stops it:
  - A session taken without its second factor cannot unlock or confirm, and
    cannot use a confirmation another person just made: it does not hold the
    dialog's value.
  - `step_up_until` grants nothing.
  - A script running in the console page is not stopped by the value. It acts as
    the console: it can choose the listed action and target of an unlock, or
    start the key prompt, and it still needs the person's code or touch. One
    proof then gives it the elevation and at most one action of the list.
  - Unlocking also opens the step-up window as before, so actions that accept
    that window ask for no code for five minutes. This change does not move any
    action into or out of that class.
  - The setup link's organization is named in the request body and is not part
    of the confirmation. The server refuses an account that is in use or belongs
    to another organization too.
  - Creating a first owner with an existing account, in an organization waiting
    for its owner, sends that account an ownership invitation and replaces a
    pending one, as it does with a typed code.
- Audit: the elevation record names the confirmed action and target.

## Data

- Migration: one nullable column on `admin_sessions` for the target and the
  hash.
- Existing data: unchanged.
- Size: one row per console session, updated by its id.

## Interface

`GET /api/v1/admin/auth/validate` gains `step_up_until`. `POST
/api/v1/admin/auth/elevate` gains an optional `confirm` object, `{action,
target, nonce}`. `POST /api/v1/admin/auth/step-up/webauthn/options` takes the
same object with `nonce_hash` in place of `nonce`. The act sends the value in
the header `X-Admin-Confirm`. All are additions: an older console is unchanged,
and a newer console with an older server shows the code field.

The confirmation of an act is stored under its own action name
(`unlock:<action>`). An API instance of an earlier version, during a rolling
upgrade or after going back, never finds it and asks for a code.

## Out of scope

- Actions that need two separate confirmations: security keys, backup codes,
  sign-up, sign-in and provider settings, removing a second factor, changing an
  owner's address, deleting an organization and approving a second request.

## Open questions

| Question | Answer |
|---|---|
| Does the reason given when unlocking survive a reload? | No. It is kept in memory only. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `handler`: `TestAdminMe_StepUpUntil` |
| R2 | `step-up-code-hint.test.tsx`, `ride-window-routes.test.ts` |
| R3, R4 | `step-up-code-hint.test.tsx`, `unlock-reason.test.tsx` |
| R5 | `routes`: `TestElevate_ConfirmGrantsOnlyThatActionAndTarget`, `TestUnlockConfirm_ActNeedsTheDialogsValue_DB`; `adminconsole`: `TestElevate_ConfirmAuditUnavailableGrantsNothing`, `TestElevate_ConfirmIsAudited`; `unlock-and-confirm.test.tsx` |
| R6 | `routes`: `TestElevate_ConfirmRefusesExcludedActions`, `TestConfirmableActions_InventoryMatchesRouteTable` |
| R7 | `routes`: `TestElevate_ConfirmGrantsOnlyThatActionAndTarget`, `TestElevate_ConfirmStoreFailureRefuses`, `TestUnlockConfirm_ActNeedsTheDialogsValue_DB`, `TestUnlockConfirm_OtherSessionsAndAdministratorsAreRefused_DB`; `postgres`: `TestConsumeFreshStepUpTarget_DB`; `unlock-and-confirm.test.tsx`, `admin-proxy.test.ts` |
| R8 | `routes`: `TestElevate_ConfirmNeedsPermissionOfTargetRole`; `unlock-and-confirm.test.tsx` |
| R9 | `routes`: `TestUnlockConfirm_LockAndSignOutRemoveIt_DB`; `postgres`: `TestConsumeFreshStepUpTarget_DB` |
| R10 | `routes`: `TestUnlockConfirm_PlainKeyTouchCarriesNoAction_DB`, `TestUnlockConfirm_KeyTouchIsForWhatItNamed_DB`; `unlock-with-key.test.tsx`; rehearsal with a virtual security key on a scratch stack |
| R11 | `routes`: `TestUnlockConfirm_DoesNotPayForOwnerRecovery_DB` |
| R12 | `routes`: `TestFactorRoutesDemandFreshStepUp`, `TestAdministratorSignInRoutesNeverRideTheWindow` |
| R13 | `handler`: `TestAdminProvisionWithPlatformRole_DB`; `create-admin-dialog.test.tsx` |
