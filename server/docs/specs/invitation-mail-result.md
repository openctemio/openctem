# Invitation e-mail: handed over or refused

- Status: Draft
- Design: [durable jobs](../architecture/durable-jobs.md)

## Problem

After an invitation the dialog says the same whether the mail server took the message or refused it. The administrator
learns that nobody can join only when the invited person complains. Solved when the dialog tells the two apart, gives a
plain reason, and offers the link when the mail did not leave.

## Requirements

- **R1.** After an invitation is created or sent again, the administrator sees one of: being sent, handed over to the
  mail server, refused, or no mail server set up.
- **R2.** "Handed over" is said only after the mail server accepted the message. It never says "delivered".
- **R3.** A refusal shows one reason from a fixed list and says whether the platform tries again. Text of the mail
  server and the name or address of any server are never returned.
- **R4.** The reason is the same for a server name that does not exist and for one with an address the platform may not
  connect to, because an organization can set its own mail server and could use the difference to explore the network.
- **R5.** When the mail did not leave, the dialog keeps the invitation link with a copy button. The link is still shown
  once and only to the person who created it.
- **R6.** Sending again replaces the earlier result.

## Acceptance scenarios

1. **Accepted** (R1, R2): given a working mail server, when an administrator invites, then the dialog shows "Sending"
   and then "Handed over to the mail server".
2. **Refused, tried again** (R1, R3, R5): given a server that refuses the login, then the dialog shows "The mail was
   not sent", the reason "sign in refused", that the platform tries again, and the link to copy.
3. **Given up** (R3): given the last attempt failed, then it says that the platform stopped trying.
4. **No mail server** (R1): given none for the organization and none for the platform, then it says so and shows the
   link; "Invitation e-mailed" is never shown.
5. **Unknown name or private address** (R4): both answer `unreachable`, with the same body.
6. **Sent again** (R6): given a refused mail, when it is sent again and accepted, then the result is "handed over".
7. **Still waiting**: given no result after 20 seconds, then the dialog says that the result is not known yet, keeps
   the link, and stops asking.
8. **Refusals**: a member without the invite right gets 403; an invitation of another organization gets 404.

## Permissions and isolation

- Who may do it: the same as sending an invitation again (team administrator with `members:invite`).
- Another organization: 404, and the job is read by organization and invitation together.
- What could be abused: reading the network through the reason (R4, five reasons only: `unreachable`,
  `sign_in_refused`, `certificate`, `message_refused`, `failed`); reading the mail server's reply (never returned).
  The time a refusal takes is not hidden, as in the existing connection tests.
- Audit: none, it is a read. Creating and sending again are audited already.

## Data

- Migration: none. The state comes from the `durable_jobs` row: none means handed over, `pending` without an error
  means being sent, `pending` with an error means refused and tried again, `dead` means given up. The worker stores the
  reason code in front of the error; a row without a code reads as `failed`.
- Existing data: unchanged. When a mail is queued again, the given-up row of the same invitation is removed.
- Size: one row at most per invitation, read by organization through the existing index.

## Interface

- `GET /api/v1/tenants/{tenant}/invitations/{invitationId}/email` answers
  `{"state": "sending|handed_over|refused|given_up|not_configured", "reason": "..."}`.
- The dialog asks every 2 seconds, for 20 seconds at most, only while it shows a new invitation.

## Out of scope

- A page that lists failing mail. The list of invitations keeps its columns.
- Bounces after the server accepted the message.

## Open questions

| Question | Answer |
|---|---|
| Show the link to a person who also gets the mail? | Yes, as today: it is shown once to the inviter |

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R6 | job state to answer, in the store's database test |
| R4 | reason mapping, unit test with both errors |
| R1, R5 | invite dialog test, one per state |
| Isolation | route test with another organization and with a member |
