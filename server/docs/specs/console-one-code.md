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
- **R5.** Unlocking may name one action and its target. After the code is
  accepted and the audit record is written, the elevation and a confirmation of
  that action are stored together.
- **R6.** Only these actions can be confirmed that way: `organization.suspend`,
  `organization.unsuspend`, `organization.owner_create`,
  `organization.owner_setup_link`, `platform_user.reset_link`,
  `platform_user.mark_verified` and `settings.email`. Any other action is refused
  and nothing is granted, not even the elevation.
- **R7.** The confirmation is spent once, within one minute, by that action on
  that target only.
- **R8.** The role being unlocked must hold the permission of the action.
- **R9.** Locking, signing out and any newer confirmation drop it.
- **R10.** A security key confirms with one touch, bound to the same action and
  target.
- **R11.** A change to who is an administrator, what they hold or how they sign
  in asks for a fresh proof each time, never the step-up window. Ending a
  session, cancelling a pending promotion and renaming one's own key stay on
  the window.
- **R12.** A new administrator can be given a platform role in the same request
  with one proof. Both permissions and the role's second approval are checked,
  both acts are audited, and when the role cannot be given nobody is created.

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
5. **An excluded action** (R6, R8)
   - Given an unlock that names an excluded or unknown action, or a role without
     its permission
   - When it is sent
   - Then the answer is 400 and the session stays read-only

6. **Administrator acts** (R11)
   - Given a session that typed a code two minutes ago
   - When an administrator is changed, without a new code
   - Then the server asks for one
7. **New administrator with a role** (R12)
   - Given an owner who creates an administrator with a platform role
   - When the role waits for a second approval or the reason is missing
   - Then the request is refused and no administrator exists

## Permissions and isolation

- Who may do it: platform administrators, with the same permissions as before.
  No route changes its permission. The routes of R11 move from the step-up
  window to a fresh proof, and renaming a security key gains the window.
- Another organization: a confirmation names one target and cannot be spent on
  another. No new cross-organization read.
- What could be abused, and what stops it: a stolen session cannot unlock or
  confirm without the second factor; `step_up_until` grants nothing; a script in
  the page cannot move a confirmation to another target.
- Audit: the elevation record names the confirmed action and target.

## Data

- Migration: one nullable column on `admin_sessions` for the target.
- Existing data: unchanged.
- Size: one row per console session, updated by its id.

## Interface

`GET /api/v1/admin/auth/validate` gains `step_up_until`. `POST
/api/v1/admin/auth/elevate` gains an optional `confirm` object. Both are added
fields: an older console is unchanged, and a newer console with an older server
shows the code field.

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
| R11 | `routes`: `TestFactorRoutesDemandFreshStepUp`, `TestAdministratorSignInRoutesNeverRideTheWindow` |
| R12 | `handler`: `TestAdminProvisionWithPlatformRole_DB`; `create-admin-dialog.test.tsx` |
| R2 | `step-up-code-hint.test.tsx`, `ride-window-routes.test.ts` |
| R3, R4 | `step-up-code-hint.test.tsx`, `unlock-reason.test.tsx` |
