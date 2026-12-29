# Who sets up an organization's sign-in

- Status: Building
- Design: [sso-authentication.md](../architecture/sso-authentication.md)

## Problem

Only a platform administrator can connect an organization's identity provider. An
owner who wants single sign-on has to ask and wait.

This part adds the switch that lets owners do it, asks the administrator of an
existing installation once, and tells every owner when a sign-in connection
changes. The owner's own settings come in a separate part. Solved when an upgrade gives owners nothing
new until the administrator says so, and no owner is surprised by a changed connection.

## Requirements

- **R1.** One platform setting says whether organization owners may set up their
  organization's sign-in.
- **R2.** A new installation starts with it on. An installation that already has an
  organization when it upgrades keeps it off until an administrator answers.
- **R3.** Until then the console asks once: allow, or keep as it is. Either answer ends the
  question. Reading the setting never does.
- **R4.** Any platform administrator reads it. Changing it needs the permission of the
  sign-up policy, a confirmation made at that moment and a reason. It is a critical audit
  entry, and every administrator is told. Two administrators at once: the later one is told
  that it changed.
- **R5.** One function answers whether owners may set up sign-in. When the setting cannot be
  read, the answer is no.
- **R6.** While it is off, an owner's or administrator's change is refused with 403
  `SET_BY_PLATFORM_ADMINISTRATOR`. Reading, signing in, and approving or rejecting what a
  platform administrator proposed work as before.
- **R7.** When a sign-in connection is added, changed, turned on or off, or removed, every active
  owner is told in the app and by mail, whoever did it: what changed, who did it, and no secret.
  One failed delivery does not stop the others or undo the change. A refused change tells nobody.
- **R8.** A change the platform made or proposed is in both audit logs, the organization's
  and the platform's, and so is the owner's decision on it.

## Acceptance scenarios

1. **Upgrade** (R2, R3)
   - Given an installation with an organization
   - When it is upgraded
   - Then owners may not set up sign-in, and the console asks
2. **New installation** (R2, R3)
   - Given an empty database
   - When the first organization is created
   - Then its owner may set up sign-in, and the console does not ask
3. **Keep as it is** (R3)
   - Given the question
   - When the administrator chooses to keep it
   - Then it stays off and is not asked again
4. **Not allowed** (R4)
   - Given a read-only administrator, or one without a fresh confirmation or a reason
   - When they send the change
   - Then it is refused and nothing changes
5. **The setting cannot be read** (R5)
   - Given a stored value that makes no sense, or no database
   - When an owner changes a connection
   - Then it is refused
6. **The platform removes a connection** (R7, R8)
   - Given an organization with two active owners and one suspended
   - When a platform administrator deletes its identity provider
   - Then both active owners are told, and both audit logs have it

## Permissions and isolation

- Who may do it: read, any platform administrator; change, the permission of the sign-up policy.
- Another organization: the setting is one value for the installation. A notice goes to
  the owners of the organization whose connection changed, and to nobody else.
- What could be abused, and what stops it: an upgrade that quietly hands owners a new
  power (R2); an unreadable setting that opens it (R5); a stolen console session that
  opens it (R4); a connection exchanged unseen (R7, R8).
- Audit: `platform.organization_setup_changed` (critical) with the old and new value and the
  reason. `organization.sso_change_approved` and `organization.sso_change_rejected` in the platform's log.

## Data

- Migration: one row in `platform_settings`, key `auth.organization_setup`, value
  `{"owners": false, "asked": false}`, only when an organization exists. No table changes.
- Existing data: unchanged. Going back removes the row unless an administrator has answered; an
  older server does not read the key.

## Interface

- `GET` and `PUT /api/v1/admin/settings/organization-setup`. The answer has `owners`,
  `needs_answer`, `source`, `version`, who changed it and when. The change takes `owners`, `reason`
  and `version`.
- Console, the page with the sign-in providers: "May organization owners set up their own
  sign-in?", "Until now only you could. Nothing changes until you choose.", "Allow" and
  "Keep as it is". Afterwards a switch, "Owners set up their own sign-in", "When off, owners
  see the settings but cannot change them."
- The question and the switch appear in the release that gives owners something to set up, not
  before it.
- Notice: "The sign-in of {organization} changed", with what changed and who did it.

## Out of scope

- The owner's settings, and what a prepared setup needs before it can be turned on.
- Stopping a connection in an emergency, and ending the sessions it issued.
- Showing one organization on the installation's sign-in page.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, R5, R6 | `internal/app/organizationsetup`: `TestOwnerSetup_*` |
| R2 | `internal/infra/postgres`: `TestOwnerSetup_UpgradeKeepsOff` |
| R3, R4 | `internal/infra/http/routes`: `TestAdminOrganizationSetup_Routes_DB` |
| R7 | `internal/app/auth`: `TestConnectionChanged_TellsEveryOwner` |
| R7, R8 | `internal/infra/http/handler`: `TestSSOConnectionChange_BothLogsAndOwners_DB` |
