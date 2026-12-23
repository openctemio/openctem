# A limit on open invitations

- Status: Agreed
- Design: [organization limits](../architecture/limits.md)

## Problem

Each person may send 50 invitations an hour, but nothing limits how many of an organization's invitations wait for an
answer. The list becomes hard to review, and many people can receive mail from one organization. Solved when there is a
sensible limit, the person who meets it knows what to do, and the platform administrator can change it.

## Requirements

- **R1.** An organization has at most 500 open invitations (not accepted, revoked or expired), whoever sent them. The
  next one is refused.
- **R2.** The refusal says how many are open, what the limit is, and where to close some.
- **R3.** A platform administrator can set another limit for an organization in the existing limits (`open_invitations`).
  Not set means 500.
- **R4.** Invitations already sent stay valid, also when an organization is over the limit at the upgrade.
- **R5.** If the limit cannot be read, the invitation is refused and the message says to try again.
- **R6.** Requests at the same moment cannot pass the limit together.

## Acceptance scenarios

1. **At the limit** (R1, R2): given 500 open, when an administrator invites one more, then 409 with 500 and 500, nothing
   is stored or sent. After one is revoked, it works.
2. **What counts** (R1): accepted, revoked and expired ones do not count, nor do another organization's.
3. **Raised or lowered** (R3): with a limit of 1000 the 501st works; with a limit of 1 the second is refused.
4. **Over the limit at the upgrade** (R4): given 700 open, then all can still be accepted and a new one is refused.
5. **Limit unreadable** (R5): refused, nothing stored.
6. **Refusals**: a member without the invite permission gets 403 as today; only a platform administrator sets the limit.

## Permissions and isolation

- Who: no new permission. Counting is per organization.
- What could be abused: filling the list to block invitations needs an administrator, and revoking frees places.
- Audit: a changed limit is audited like the other limits.

## Data

No migration. One count per invitation, on the organization's rows, under the lock that exists today.

## Interface

- API: 409 `INVITATIONS_TOO_MANY_OPEN` with `open` and `limit`.
- Invite dialog, English: "{open} invitations are open and the limit is {limit}. Close some in the Invitations list on
  this page, or wait until they expire."
- Console, organization limits: "Open invitations (500 if not set)".
- This rule blocks, but it is on by default: it is a protection against misuse at a size normal use does not reach.

## Out of scope

- The hourly limit per person, seats and the daily limit.

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/infra/postgres`: `TestInvitationOpenCap_DB` |
| R2 | `internal/infra/http/handler`: `TestWriteOpenInvitationsError` |
| R3, R4, R5, R6 | `internal/infra/postgres`: `TestInvitationOpenCap_OrganizationLimit_DB` |
