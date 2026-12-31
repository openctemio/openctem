# What an organization's sign-in proves

- Status: Building
- Design: none. Today's behaviour:
  [sso-authentication.md](../architecture/sso-authentication.md) and
  [sensor-pairing.md](../architecture/sensor-pairing.md)

## Problem

An organization's identity provider vouches for a person. Three things were taken
as proof that had not been shown:

- A new session was taken as a new sign-in, although the provider may have opened
  it without asking the person anything.
- With Google Workspace and Okta, the address came from the profile answer without
  checking that it described the person named in the identity token.
- A person removed from an organization came back by signing in again, because
  automatic admission treated them as new.

## Requirements

- **R1.** Where an account without a password and without an authenticator code
  proves itself by a recent sign-in, the sign-in counts only when the person was
  asked for it in the last 10 minutes. For an organization's sign-in that is the
  time the provider says it authenticated them. A session that was only created
  recently does not count. When the time cannot be read, the action is refused.
- **R2.** An OpenID Connect profile answer is used only when its `sub` is the `sub`
  of the verified identity token. A missing or different one refuses the sign-in
  before any account is read.
- **R3.** An organization's sign-in does not admit again a person who was removed
  from that organization. An invitation, an administrator or directory
  synchronisation brings them back.
- **R4.** When the membership cannot be read, nobody is admitted.
- **R5.** A refusal under R3 is the one answer of
  [organization-sign-in-one-answer.md](organization-sign-in-one-answer.md), no
  sooner than its shortest time, and stores nothing.

## Paths

| Path | R1 | R2 | R3, R4 | What stays |
|---|---|---|---|---|
| First sign-in | | yes | | Admitted only on a domain the organization proved by DNS |
| Returning person | | yes | yes | A member signs in as before |
| Invited person | | yes | | Claimed only on a proved domain, with an address the provider verified |
| Account with a password | | yes | | Never adopted by its address |
| Person removed earlier | | | yes | |
| The same request again | | | yes | Refused again; a used callback stays unusable |
| A sensitive action after sign-in | yes | | | Password or code where the account has one |

An address that only the organization or its provider states is not proof on its
own: without the organization's DNS proof of the domain it neither creates an
account nor opens an existing one. This holds today and has tests.

## What the person sees

- R1: the existing request to sign in again. Signing in at the provider with its
  question answered lets the action through.
- R2: "user information could not be read", as for any failed profile answer.
- R3: the one refusal of an organization's sign-in.

## Acceptance scenarios

1. **Remembered sign-in** (R1): given an account without password or code whose
   provider authenticated it hours ago, when it approves a sensor with a new
   session, then it is asked to sign in again.
2. **Another person's profile** (R2): given a profile answer with another `sub`, or
   none, then there is no session, account or link.
3. **Removed, returning** (R3, R5): given a removed person, with automatic
   admission on and the domain proved, when they sign in once and again, then both
   attempts get the one refusal and they stay removed.
4. **Membership unreadable** (R4): then no session and no membership.

## Permissions and isolation

- Who may do it: public sign-in routes and the signed-in person's own action.
- Another organization: no answer mentions one.
- What could be abused, and what stops it: an unlocked browser whose provider
  still remembers the person (R1); a profile answer about somebody else (R2); a
  directory account that outlives the removal (R3).
- Audit: unchanged.

## Data

- Migration: none. Existing data: unchanged. No new query.

## Interface

No new page or setting.

## Out of scope

- SAML, which already refuses a removed person.
- Social sign-in.
- Accepting an invitation while signing in: a removed person whose only way in is
  the organization's provider cannot accept one yet. Directory synchronisation or
  an administrator brings them back.
- Google Workspace does not ask again on request, so a person without password or
  code there turns on the authenticator code to approve a sensor.

## Tests

| Requirement | Test |
|---|---|
| R1 | `tests/unit` `TestStepUp_SilentProviderSignInIsNoProof` |
| R2 | `internal/app/auth` `TestOIDCProfileOfAnotherSubjectRefused` |
| R3, R5 | `internal/app/auth` `TestOrganizationSignInPaths` |
| R4 | `internal/app/auth` `TestOrganizationSignIn_UnreadableMembershipAdmitsNobody` |
