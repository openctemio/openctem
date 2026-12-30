# Link an organization's sign-in to an account with a password

- Status: Building
- Design: none. Today's behaviour:
  [sso-authentication.md](../architecture/sso-authentication.md), "Linking an
  existing account", and [step-up-reauth.md](../architecture/step-up-reauth.md)

## Problem

A person who already has a password is never joined to an organization's
identity provider because the e-mail address matches. They link it themselves
under Account > Security. That link has two gaps:

- **SAML has no link.** The sign-in is refused, and Account > Security lists
  OIDC providers only. A person whose SAML identity is already bound signs in
  normally; what is missing is the binding for an account with a password. The
  console recommends SAML, so an organization whose people have passwords can
  turn it on and find that none of them can use it.
- **Google Workspace over OIDC very likely cannot be linked.** The link asks for
  a fresh authentication with `max_age=0` and refuses an id_token without
  `auth_time`. Google documents `auth_time` only for a request that names it in
  the `claims` parameter, from an app that is published and verified and has
  "Session age claims" on. It does not document `max_age`, and says it does not
  support requests to authenticate again. We never send `claims`. Our tests use
  a made-up Okta that sends `auth_time`; none covers Google. This is read from
  the code and Google's pages, **not** tried against Google.

The same missing `auth_time` closes the confirmation of sensitive actions to a
person who signs in through Google only: "Sign in again" is refused, and an
account without a password cannot set up an authenticator here.

Solved when a person with a password can link either kind of provider, and each
refusal says what to do next.

## Requirements

### Link a SAML sign-in

- **R1.** Account > Security lists every active sign-in of the person's
  organizations, SAML included, each with Link or Unlink.
- **R2.** Starting a link needs the authenticator code, or the password for an
  account without one, typed for this link. An earlier confirmation does not count.
- **R3.** The SAML request asks for a new authentication (`ForceAuthn`). Its ID
  says that it is a link, so an answer to a link never signs anyone in, not
  even when the link has expired, and an answer to a sign-in never links.
- **R4.** The answer passes every check of a SAML sign-in. It binds nothing by
  itself. The verified identity waits two minutes under a single-use code, and is
  bound only when the same account, session and browser that started ask for it.
- **R5.** At that moment the session is still active, the account is active and an
  active member, the connection is still enabled and unchanged, and the
  organization has verified the domain of the address in the answer.
- **R6.** Refused: an answer without a stable subject (also on a connection that
  still matches by e-mail), an identity of another account, a second identity of
  the same provider.
- **R7.** Linking and unlinking end the person's other sessions, are written to
  the audit log of the account and of the organization, and are announced by
  e-mail. A link opens no session and does not count as a confirmation.
- **R8.** Nothing is ever linked automatically. The address on the account does
  not change.

### What counts as fresh

- **R9.** An authentication at the provider is fresh only when the provider signed
  a time at most 5 minutes old (`auth_time`, `AuthnInstant`). The time the token
  was issued is never used in its place.
- **R10.** The Google request names `auth_time` in the `claims` parameter. An
  `auth_time` that comes back is checked as for any provider.
- **R11.** A link with Google Workspace is accepted without `auth_time` when all
  of this holds: R2 and the single-use state, nonce and browser binding; the
  token was issued after the link started; and the token's verified address, in
  the organization's Google domain, is the account's own address. The address is
  the one in the verified token, not the one of a later lookup, and both are
  compared in the form accounts are stored in: trimmed and in lower case. Dots,
  plus signs and aliases are not folded. An `auth_time` that is present but old
  falls under the same rule. Other OIDC providers and SAML keep requiring a
  fresh time. The audit entry of such a link says "address matched, not fresh".
- **R12.** R11 is for links only. Confirming a sensitive action still needs a
  fresh time, or the person's own code or password.

### Say what to do

- **R13.** Where a sign-in needs a link, the text is one that can be shown to
  anyone: "You cannot sign in this way yet. If you have an account here, sign in
  with it, then link this sign-in under Account > Security. Otherwise ask your
  administrator." It does not say whether an account exists. Every refusal gives
  this one answer: [organization-sign-in-one-answer.md](organization-sign-in-one-answer.md).
- **R14.** When Google gives no fresh time, "Sign in again" says so and how to go
  on, and does not end the current session first.
- **R15.** Before single sign-on is required, the console shows how many active
  members have a password and no linked sign-in. It informs and does not block. A
  member whom the requirement keeps out of the organization still reaches
  Account > Security and can link.
- **R16.** Until R1 to R8 ship, the console's SAML setup says: "People who already
  have a password here cannot use SAML yet. New people can. For people with a
  password, choose OIDC." The Google choice leaves out the last sentence until
  R11 ships. The how-to pages say the same where they recommend SAML, and the
  architecture page no longer says that every SAML identity binds at its first
  sign-in.

## Acceptance scenarios

1. **Link SAML** (R1-R4, R7): given a member with a password and an enabled
   connection, when they type their code and sign in at the provider, then the
   row says Linked, their next SAML sign-in opens this account, other sessions
   have ended, both audit logs have the entry and the mail is sent.
2. **Wrong or missing proof** (R2): 403, no request is made, the failure counts.
3. **Answer to a link at the sign-in, and the reverse** (R3): refused, no session,
   nothing bound; the same for a link that expired, and when the store that holds
   the links cannot be read.
4. **Somebody else finishes** (R4): another account, another session of the same
   account, another browser, a used or expired code: refused and the code is spent.
5. **State changed on the way** (R5): session ended, member suspended or removed,
   connection disabled or its certificate replaced, domain no longer verified:
   refused, one case each.
6. **Identity not usable** (R6): no stable subject, bound to another account,
   second subject of the provider: refused, one case each.
7. **Another organization** (R5): a person who is not a member gets the answer of
   an unknown organization; a connection of organization B never completes a link
   started for A.
8. **Old authentication** (R9): `AuthnInstant` an hour old or absent: refused.
9. **Google without `auth_time`** (R10, R11): the request carries the claim; same
   address: linked; another address, unverified address, other Google domain, or
   a token issued before the start: refused with the reason. `a.b@` and `ab@`, or
   `a+x@` and `a@`, are different addresses; `A@` and `a@` are the same.
   When the token and the user information name different addresses, the token's
   decides. The audit entry says "address matched, not fresh", and after the link
   the session still has to confirm a sensitive action.
10. **Okta or Entra without `auth_time`** (R11): refused as today.
11. **Confirming with Google** (R12, R14): no or old `auth_time` does not open the
    window; the text explains, and the person is still signed in.
12. **Unlink** (R7): needs the proof; the password still works; the next SAML
    sign-in asks for a link again.
13. **Requirement on** (R15): the count is shown; a member without a link is kept
    out of the organization, links, and gets in through the provider.

The test provider for Google sends `auth_time` only when the request names it and
the test turns the setting on, as Google documents.

## Permissions and isolation

- Who may do it: the signed-in person, for their own account. No administrator can
  link for someone else.
- Another organization: the organization comes from the stored link, never from
  the answer. The identity is keyed to the connection's organization.
- Audit: linked, unlinked, refused proof. Each link records whether the provider
  authentication was fresh or the address matched.

What could be abused, and what stops it:

| Threat | What stops it |
|---|---|
| Someone at an unlocked computer links their own identity to keep access | R2, mail, other sessions end |
| A prepared page makes a person finish a link that someone else started | R4: account, session and browser must match |
| On a shared browser, a person links the identity of a colleague who is still signed in at the provider | R9; for Google R11, because the addresses differ |
| An answer or a code is replayed or moved to a sign-in | R3, R4, single use |
| An organization's provider names a person who is not its own | R5, R2 and explicit consent; the session counts as single sign-on for that organization only |
| A stolen session, with Google still signed in, confirms a sensitive action | R12: a new token shows only that the browser is signed in at Google |

What R11 leaves open: a Google session that is itself in the wrong hands, together
with the person's password or code here. That person could already sign in.

## Data

- Migration: none. The link in progress lives in the state store (request 10
  minutes, verified identity 2 minutes); the binding uses the existing table.
- Existing data: unchanged.
- Size: one small query per organization of the person. R15 is one count over the
  members of one organization, with `tenant_id`.

## Out of scope

- Linking by an administrator, and linking many people at once.
- An own authenticator for people without a password. Without it, a Google-only
  person confirms a sensitive action only when Google sends a fresh `auth_time`
  (settings above, and signing out of Google first). It needs its own spec: setting
  one up from a stolen session must not be possible.

## Decisions

- **D1. Google without `auth_time`:** the same address is needed (R11). Any address
  after our own proof would leave the shared browser open; refusing would leave
  people with a password without a way.
- **D2. SAML provider that ignores `ForceAuthn`:** refused. What Google's SAML does
  has not been tried.
- **D3. Requiring single sign-on while people are not linked:** the count is shown,
  nothing is blocked.
- **D4. Order:** first R9 to R14 and R16, then R1 to R8 and R15.

## Tests

| Requirement | Test |
|---|---|
| R9, R10 | `pkg/oidc` `TestMaxAuthAge`; `internal/app/auth` `TestGoogleAgain_TheRequestNamesAuthTime`, `TestGoogleSignInAgain_NeedsANewSignIn`, `TestSSOLink_OtherProvidersStillNeedANewSignIn` |
| R11 | `internal/app/auth` `TestGoogleLink_WhichAddressCounts`, `TestGoogleLink_FreshSignInIsRecordedAsFresh` |
| R11, R12 | `internal/app/auth` `TestGoogleLink_AddressMatchedNotFresh` |
| R13 | `web` `login-error.test.ts` |
| R14 | `web` `step-up-dialog.test.tsx`, `login/__tests__/page.test.tsx`, `callback/[provider]/__tests__/route.test.ts`, `sso-auth-actions.test.ts`, `login-form-saml.test.tsx`; `internal/infra/http/handler` `auth_error_codes_test.go` |
| R16 | `web/console` `sso-guided-setup.test.tsx` |
| R1 to R8, R15 | Named when their failing tests are written |
