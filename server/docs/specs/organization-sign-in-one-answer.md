# One answer when an organization's sign-in does not let a person in

- Status: Building
- Design: none. Today's behaviour:
  [sso-authentication.md](../architecture/sso-authentication.md) and
  [saml-sso.md](../architecture/saml-sso.md)

## Problem

A person whom an organization's identity provider authenticated, and who cannot
enter, got one of several answers: not a member, sign in with your password,
registered with a different method, domain not allowed. Most of them did not say
what to do next, and which one appeared depended on the account. Accounts are
shared by every organization, so the answer should be the same for everybody.

Solved when every such refusal is one answer that tells the person how to go on.

## Requirements

- **R1.** After the identity provider's response is verified, these get the same
  answer: an address without an account, a known person who is not a member, an
  account with a password, an invited account that cannot be claimed, an account
  made with another provider, an account bound to another person of the same
  provider. Membership and a verified domain do not change the answer.
- **R2.** OpenID Connect answers `403 ACCOUNT_LINK_REQUIRED`: "You cannot sign in
  this way yet. If you have an account here, sign in with it, then link this
  sign-in under Account > Security. Otherwise ask your administrator." SAML, which
  has no link yet, returns to `/login?error=saml_ask_admin`.
- **R3.** The answer comes no sooner than 300 ms after the identity was verified,
  so its time does not show what was looked up.
- **R4.** The reason is written to the server log and is in no answer.
- **R5.** Nothing is linked or created by a refused sign-in.
- **R6.** Answers that do not depend on an unproved account stay: waiting for
  approval, no free seat, a domain the provider's settings exclude, an address the
  provider did not verify, a response that is not valid.

## Acceptance scenarios

1. **Same answer** (R1, R2): given each kind of person of R1, when they sign in
   through the organization's Entra ID or SAML provider, then the status, code and
   text are identical.
2. **Same time** (R3): each of them waits at least 300 ms. A person who closes the
   page ends the wait.
3. **No reason** (R4): the error that leaves the service does not contain it.
4. **Other failures** (R6): waiting for approval, an invalid token and a database
   failure keep their own answer.
5. **The linked person** signs in as before.

## Permissions and isolation

- Who may do it: public sign-in routes; nothing changes in who gets in.
- Another organization: no answer mentions one.
- What could be abused, and what stops it: an organization can make its own
  provider name any address. R1 to R4 give it the same answer for all of them.
  Holding a request for up to 300 ms is bounded by the sign-in rate limits.
- Audit: unchanged.

## Data

- Migration: none. Existing data: unchanged. No extra query.
- Several versions: an older web app knows both codes. `SSO_NOT_A_MEMBER` and
  `SSO_DIFFERENT_METHOD` stay known to the web app for an older server;
  `SSO_NOT_A_MEMBER` is still used when a signed-in person starts a link.

## Interface

Texts in R2. No new page and no setting.

## Out of scope

- Linking during the first sign-in (its own spec).
- Social sign-in, whose provider has proved the address.

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/app/auth` `TestFederatedRefusal_SameAnswer` |
| R2 | `internal/infra/http/handler` `TestFederatedHandlersUseTheTable`, `TestSAMLRedirectCarriesACode`; `web` `login-error.test.ts` |
| R3 | `internal/app/auth` `TestFederatedRefusal_SameTimingClass` |
| R4, R6 | `internal/app/auth` `TestFederatedRefusal_KeepsOtherFailures` |
| R5 | `internal/app/auth` `TestFederatedRefusal_SameAnswer`, `TestOIDCCallback_JIT_UnverifiedDomainRefusedNothingCreated` |
