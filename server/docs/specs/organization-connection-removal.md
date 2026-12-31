# Removing an organization's sign-in connection

- Status: Building
- Design: [sso-authentication.md](../architecture/sso-authentication.md)

## Problem

An organization can require single sign-on while its last connection is deleted
or turned off. Its members then cannot get in. Nobody who removes a connection is
told how many people can sign in through it, or how many may be left without a way in.

Solved when the last working connection cannot be removed while single sign-on is
required, and when the numbers are known before any connection is removed.

## Requirements

- **R1.** While an organization requires single sign-on, no write may leave it without a
  working connection: deleting or turning off an OpenID Connect or SAML connection, approving a
  waiting change, or saving values that stop it from working. The answer is 409
  `LAST_SSO_CONNECTION` and nothing changes.
- **R2.** The check and the write are one transaction, and turning the requirement on
  takes part in it. Two people acting at once cannot get past it.
- **R3.** A connection works when the sign-in page would offer it. A change waiting for
  approval does not count.
- **R4.** An organization that already has no working connection can still remove or
  correct what it has.
- **R5.** Without the requirement, removing works as today. Deleting the organization is
  not affected.
- **R6.** For one connection the server counts, within that organization only: active
  members; members who can sign in through it; those of them who may lose their way into
  this organization; owners who can still get in without it. The second and third have two
  names and are never shown as "uses this connection": see Data.
- **R7.** Another way is another working connection the member uses, or, when single
  sign-on is not required, a password or a social sign-in that is on. When it is required,
  a password or social sign-in counts for owners only, and only with two-factor. A
  member's temporary exception does not count: it ends.
- **R8.** Only numbers leave the function, never names. Another organization's connection
  is not found.
- **R9.** Counting takes one query, which reads the members once and not one by one, and stays under two seconds for 10,000 members.
  The numbers are exact: an owner decides with them.

## Acceptance scenarios

1. **The last one** (R1)
   - Given single sign-on is required and one connection works
   - When an administrator deletes it or turns it off
   - Then the answer is `LAST_SSO_CONNECTION` and it still works
2. **One of two** (R1, R3)
   - Given an OpenID Connect and a SAML connection both work
   - When one is removed
   - Then it is removed, and the other cannot be
3. **At the same time** (R2)
   - Given two working connections
   - When both are removed at once
   - Then exactly one is
4. **Waiting change** (R1, R3)
   - Given a waiting change that turns off the last connection
   - When an owner approves it
   - Then it is refused and the change still waits
5. **Counts** (R6, R7)
   - Given members of two organizations with one Microsoft directory
   - When one organization's connection is counted
   - Then only its own members are counted

## Permissions and isolation

- Who may do it: as today for the writes. The counts have no route yet; what shows them
  checks who may ask.
- Another organization: every query carries the organization; its connection answers not
  found.
- What could be abused, and what stops it: a platform administrator locking members out by
  removing the connection (R1). Learning from a count whether one person has a password:
  the numbers go to the organization's owners and administrators only, without names.
- Audit: a refused removal changes nothing and writes no "deleted" entry.

## Data

No migration. An OpenID Connect identity does not say which organization it was used in. A
member who linked the same directory through another organization is therefore counted: they
can sign in through this connection, and may lose their way in. Counting too many is the safe
side. The page says "N members can sign in through it" and "N may lose their way in".

## Interface

- `LAST_SSO_CONNECTION` (409) on `DELETE` and `PUT` of an identity provider, `DELETE` and
  `PUT` of the SAML configuration, and approving a change.
- Text: "Turn off "Require single sign-on" first" and "This is the last connection.
  Without it, members could not get in. Nothing changed."

## Out of scope

- Ending the sessions a removed connection issued, and stopping one in an emergency.
- Showing the numbers.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R4, R5 | `internal/infra/postgres`: `TestLastConnection_CannotBeRemovedWhileRequired` |
| R2 | `internal/infra/postgres`: `TestLastConnection_TwoAtOnce` |
| R1 | `internal/infra/http/handler`: `TestLastConnection_AnswersConflict` |
| R6, R7, R8 | `internal/infra/postgres`: `TestConnectionUsage_OwnOrganizationOnly`, `TestConnectionUsage_WhenRequired`, `TestConnectionUsage_EveryMix` (every mix of ways to sign in against the rules written out) |
| R9 | `internal/infra/postgres`: `TestConnectionUsage_TenThousandMembers` |
