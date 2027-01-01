# An owner sets up an authenticator from the company sign-in

- Status: Building
- Design: [two-factor authentication](../architecture/user-two-factor-authentication.md), [step-up](../architecture/step-up-reauth.md)

## Problem

An owner who signs in only through the company's identity provider has no
password, so cannot set up an authenticator app, and cannot do what asks for a
code. Solved when such an owner can set one up alone, without a password.

## Requirements

- **R1.** An active owner with no password and no own sign-in, in a session that
  the organization's own connection issued, can set up an authenticator. Nobody
  else can this way.
- **R2.** It takes a session, a sign-in at the provider at most 10 minutes old,
  and a six-digit code mailed to the account's own address (10 minutes, 5 tries,
  5 an hour, 10 a day; bound to person, organization and session).
- **R3.** Where no code can be mailed or the sign-in cannot be confirmed, the
  platform console issues a setup code (one hour, once, audited, the owners are
  told). It works only in the owner's own session.
- **R4.** It never replaces an active authenticator, and only the secret whose
  code was checked becomes active.
- **R5.** It counts only in the organizations it was set up for. No organization
  left means none. Elsewhere the account is as if it had none.
- **R6.** Acts on the account are refused while the person also belongs to an
  organization where it does not count. It never opens the console.
- **R7.** A step-up is asked for the organization in use. A person without a
  password, where the authenticator does not count, can step up by signing in
  again at the session's own provider; that proof serves one session.
- **R8.** A second organization is added with a code from the same app. A new
  phone takes a proof code and a recovery code or the old app. Set up again with
  the account's own password, it counts everywhere.
- **R9.** Setting it up ends the other sessions, is audited and is mailed to the
  account. The account is told when a first password is set.
- **R10.** Existing authenticators work as before.

## Acceptance scenarios

1. **Set up** (R1, R2, R9): given such an owner, when they ask for a code, type
   it and then a code from the app, then it is on with ten recovery codes, other
   sessions end and the account is told.
2. **Refusals** (R1, R2): an old sign-in, no code, a wrong, expired or used
   code, another session, person or organization, a member, a former owner, an
   account with a password: nothing is set up.
3. **Console code** (R3): given no mail, when an administrator issues a code,
   the owner can use it once in their own session. When both the app and the
   recovery codes are lost, the console's two-factor reset turns it off and the
   owner sets one up again.
4. **Already on** (R4, R8): a second set-up shows no secret; a code from the app
   adds the organization.
5. **Elsewhere** (R5, R6): in another organization every rule answers as for an
   account without an authenticator.
6. **Step-up** (R7): a code or sign-in proven for one organization does not
   stand in another, except as R7 says.
7. **New phone** (R8): proof code plus recovery code gives a new secret with the
   same reach.
8. **First password** (R9): given an account that had signed in and had no
   password, when one is set, then it is told.
9. **Upgrade** (R10): rows from before the migration behave as before.

## Permissions and isolation

- Who may do it: R1, for their own account. The console code: the platform
  credentials permission with step-up.
- Another organization: no effect there (R5).

| What could be tried | What stops it |
|---|---|
| Typing another address | No address is accepted |
| Guessing a code | Five tries, rate limits, account lockout |
| Using a code elsewhere | Bound to person, organization and, when mailed, session |
| Learning whether an account exists | Every call needs a session and is about that account |

- Audit: `auth.setup_code_requested`, `platform_user.setup_code_issued`,
  `auth.mfa_enabled`.

## Data

- Migration `20261231102000_company_sign_in_factor`: two new tables, new columns
  with defaults. No existing row changes.

## Interface

`POST /api/v1/me/2fa/email-code`, `email_code` or `setup_code` on the two-factor
setup and replacement routes, and
`POST /api/v1/admin/platform-users/{user_id}/setup-code`. No setting.

## Out of scope

- A password for such an owner, passkeys, and the web screens (their own pull
  requests).

## Not covered by a test

- The web path is not proven end to end; the web screens do not exist yet.
- The scenarios run at the service level. The status and code of each refusal
  are tested on the handler's error mapping, not by calling each route.

## Tests

Package `internal/app/auth` unless named.

| Requirement | Test |
|---|---|
| R1 | `TestOwnerSetsUpCode_OnlyOwnersOfThisOrganization`, `_NeedsASessionAndNoOwnSignIn`, `_FormerOwnerAndOtherSession`, `TestMFAStatus_CompanySession`; `internal/infra/http/routes` `TestTenantlessAllowed_SettingUpTwoFactor` |
| R2 | `TestOwnerSetsUpCode_NeedsNewSignInAndMail`, `_ProviderDoesNotConfirm`, `_OldStatedTimeAsksToSignInAgain`, `TestEmailCode_Limits`, `_AddressNeverTyped`, `_IsAudited`, `_SendingFails`, `_UndeliveredCountsForTheDay`, `_TwoUsesAtOnce`; `pkg/email` `TestSetupCodeMail_CodeOnlyInTheBody` |
| R3 | `TestSetupCode_FromConsole`, `_ForNewPhoneAndSecondOrganization`, `_TellsTheOwner`, `TestConsoleReset_CompanyAccountThatLostBoth`; `internal/infra/http/routes` `TestFactorRoutesDemandFreshStepUp`, `TestCredentialActionsNeedTheCredentialsPermission` |
| R4 | `TestOwnerSetsUpCode_NeverOverAnExistingOne`, `TestActivate_OnlyTheCheckedSecret`; `internal/infra/postgres` `TestFirstPendingSecretWritesNothingActive` |
| R5 | `TestCompanyFactor_CountsOnlyHere`, `_ElsewhereIsAsNone`, `_SecondOrganization`, `_EveryReaderIsListed`, `TestRequireSSO_CompanyOnlyOwnerIsNoEmergencyWay` |
| R6 | `TestCompanyFactor_ElsewhereIsAsNone`, `TestLimitedFactor_SuspendedMembershipCounts`; `internal/adminbootstrap` `TestPromote_RefusesAnOrganizationOnlyAuthenticator` |
| R7 | `TestStepUpElsewhere_*`, `TestStepUp_LimitedFactorStillAskedWhereItCounts`; `tests/unit` `TestStepUpCallersNameTheOrganization` |
| R8 | `TestCompanyFactor_SecondOrganization`, `TestAddOrganization_ReplayedCodeIsNoFailure`, `TestNewPhone_CompanyAccount`, `TestLimitedFactor_ReplaceWithOwnPassword` |
| R9 | `TestOwnerSetsUpCode_TellsTheAccount`, `_TellsTheOtherOwners`, `TestResetPassword_FirstPasswordOnUsedAccountIsTold` |
| Refusals over HTTP | `internal/infra/http/handler` `TestCompanyFactorRefusals_StatusAndCode`, `_ConsoleRequest` |
| R10 | `internal/infra/postgres` `TestCompanySignInFactorMigration_DB`, `TestStepUpElsewhere_AccountWideIsUnchanged` |
