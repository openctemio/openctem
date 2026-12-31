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
  account with a password (open, locked, suspended or with an address that was
  never verified), an invited account that cannot be claimed, an account made with
  another provider, an account bound to another person of the same provider.
  Membership and a verified domain do not change the answer.
- **R2.** OpenID Connect answers `403 ACCOUNT_LINK_REQUIRED`: "You cannot sign in
  this way yet. If you have an account here, sign in with it, then link this
  sign-in under Account > Security. Otherwise ask your administrator." SAML, which
  has no link yet, returns to `/login?error=saml_ask_admin`.
- **R3.** The answer comes no sooner than 300 ms after the identity was verified,
  so its time does not show what was looked up.
- **R4.** The reason is written to the server log, as a fixed text without the
  address or anything the provider sent, and is in no answer.
- **R5.** A sign-in refused with this answer creates no account, no membership and
  no session, and links no account that has a password.
- **R6.** Other answers stay: waiting for approval, no free seat, a suspended
  account, a domain the provider's settings exclude, an address the provider did
  not verify, a response that is not valid. "Known limits" says where the first
  three tell an account from no account.
- **R7.** A connection that is turned off, one that was never set up or is not
  complete, one whose stored client secret cannot be read, and an organization that does not exist get the same `404
  SSO_NOT_CONFIGURED`, with the same body and headers, at the start of a sign-in
  and at its callback. Only the server log says which it was. The platform
  administrators' list of connections marks a client secret that cannot be read and
  asks for it again.
- **R8.** The organization's own rules are read before anything is stored. A person
  it does not let in is not linked, whatever kind of account they have.
- **R9.** The account, the link and the membership of an admitted person are stored
  together or not at all. Someone who waits for approval gets that answer at every
  sign-in, over SAML too. No free seat leaves no account behind, and the same person
  gets in once a seat is free. When several new people arrive together for the last
  seat, one gets in and the others leave nothing.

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
6. **Connection that cannot be used** (R7): turned off, never set up, not complete,
   secret not readable, unknown organization: one answer, also through the web.
7. **Refused, nothing stored** (R8): given an invited person of another
   organization and automatic admission off, when they are refused, then no link
   exists.
8. **No free seat** (R9): given a full organization, when an unknown person signs
   in, then no account, link or membership exists; after a seat is free the same
   sign-in works.
9. **Twice at once** (R9): given an unknown person, when they sign in twice at the
   same moment, then both work and there is one account, one link, one membership.
10. **The last seat** (R9): given one free seat, when several new people sign in at
   the same moment, then one gets in, and the others find no free seat and leave no
   account, link or membership. A seat that becomes free while a person signs in is
   given to them.

## Known limits

Does the answer differ between a person who has an account elsewhere on this
installation and an address nobody has here? Nobody in this table is a member of the
organization. "Refused" is the one answer of R1.

| Automatic admission | Unknown address | Account elsewhere, with a password or made with another provider | Account elsewhere, invited and not used yet |
|---|---|---|---|
| Off | Refused | Refused | Refused |
| On, but the organization has not proved the address's domain | Refused | Refused | Refused |
| On, domain proved | Signed in | **Refused** | OpenID Connect: signed in. SAML: **refused** |
| On, domain proved, approval required | Waiting for approval | **Refused** | OpenID Connect: waiting for approval. SAML: **refused** |
| On, domain proved, no free seat | No free seat | **Refused** | OpenID Connect: no free seat. SAML: **refused** |

- **The bold answers differ, and cannot be made equal.** An unknown person is
  admitted, while a person who has an account must first show that it is theirs.
  Refusing the unknown person too would switch automatic admission off, and
  admitting the other one would hand over an account by its address. So an
  organization with automatic admission can learn that an address **on a domain it
  has proved to own by DNS** has an account here. It cannot for any other address.
- **Suspended account.** One with a password gets the refused answer in every row,
  like one that is not suspended. "Account is suspended" comes only after the
  person was matched to an account this sign-in may open: a member, or, with
  automatic admission on and the domain proved, an account that was linked to this
  provider before or was invited and not used yet. In the second case it differs
  from an unknown address, within the limit above.
- **Suspended membership.** The person signs in, and the organization does not
  open. This differs from an unknown address, and tells the organization only about
  its own member. An account with a password that was never linked is refused.
- **Removed membership.** Refused with the same answer, also where automatic
  admission is on ([organization-sign-in-proof.md](organization-sign-in-proof.md)).
- **Waiting for approval** also answers a person who already waits, in every row.
  The organization has that request in its own list.
- **Time.** R3 covers the refused answer only. The other answers already say by
  their text that the person was admitted, waits, or found no seat, so hiding their
  time would hide nothing between them. Within one of them, a new account and an
  invited one take different reads. That can show an unused invitation, again only
  for an address on a proved domain.
- **Accounts from before.** An account that an earlier version left without a
  membership, because there was no free seat, stays. With OpenID Connect the person
  is admitted at the next sign-in with a free seat. With SAML an administrator adds
  or invites them.

## Permissions and isolation

- Who may do it: public sign-in routes; nothing changes in who gets in.
- Another organization: no answer mentions one.
- What could be abused, and what stops it: an organization can make its own
  provider name any address. R1 to R4 give it the same answer for all of them,
  except as said under "Known limits".
  Holding a request for up to 300 ms is bounded by the sign-in rate limits.
- Audit: unchanged.

## Data

- Migration: none. Existing data: unchanged. No extra query, except that admitting a
  new person to an organization with a seat limit reads the limit and counts the
  seats once more.
- Other ways to become a member (an invitation, an administrator, SCIM) keep the
  rule of [limits.md](../architecture/limits.md): two at the same moment can pass
  the seat limit by one.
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
| R4 | `internal/app/auth` `TestFederatedRefusal_LogHoldsTheFixedReasonOnly` |
| R4, R6 | `internal/app/auth` `TestFederatedRefusal_KeepsOtherFailures` |
| Known limits | `internal/app/auth` `TestFederatedRefusal_AccountElsewhereAndAutomaticAdmission` |
| R7 | `tests/unit` `TestSSOConnectionRefusal_SameAnswerAtTheStart`, `TestSSOConnectionRefusal_SameAnswerAtTheCallback`, `TestSSOProviderList_SaysTheSecretCannotBeRead`; `web/console` `sso-pending-approval.test.tsx`; `web/e2e` `67-organization-sign-in.spec.ts` |
| R5 | `internal/app/auth` `TestFederatedRefusal_SameAnswer`, `TestOIDCCallback_JIT_UnverifiedDomainRefusedNothingCreated` |
| R8, R9 | `internal/app/auth` `TestFederatedAdmission_AllOrNothing`, `TestFederatedAdmission_WaitingPersonSignsInAgain`, `TestFederatedAdmission_StoreFailureIsItsOwnError`, `TestFederatedAdmission_SeatFreedBetweenTheDecisions`, `TestFederatedAdmission_DB`; `tests/unit` `TestSSOService_CompleteFederatedLogin_NoMembershipStoreRefuses` |
