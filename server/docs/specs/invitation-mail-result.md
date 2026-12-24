# Invitation e-mail: handed over or refused

- Status: Agreed
- Design: [durable jobs](../architecture/durable-jobs.md)

## Problem

After an invitation the dialog says the same whether the mail server took the message or refused it. The administrator
learns that nobody can join only when the invited person complains. Solved when the dialog tells the two apart, gives a
plain reason, and offers the link when the mail did not leave.

## Requirements

- **R1.** After an invitation is created or sent again, the administrator sees one of: being sent, handed over to the
  mail server, refused, given up, no mail server set up, or that the result is not known.
- **R2.** "Handed over" is said only from a record that the platform writes after the mail server accepted the message.
  A missing job is never read as success. It never says "delivered".
- **R3.** A refusal shows one reason from a fixed list and says whether the platform tries again. Text of the mail
  server and the name or address of any server are never returned.
- **R4.** The reason is the same for a server name that does not exist and for one with an address the platform may not
  connect to, because an organization can set its own mail server and could use the difference to explore the network.
- **R5.** When the mail did not leave, the dialog keeps the invitation link with a copy button. The link is still shown
  once and only to the person who created it.
- **R6.** Sending again clears the earlier result. A result of an older send never marks a newer one.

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
8. **Mail server set up later** (R1, R2): given an invitation made while there was no mail server, when one is set up
   afterwards and the result is asked, then it is "not known", with the link if it is still on screen, and never
   "handed over".
9. **Old send ends last** (R6): given a slow first send and an invitation that was sent again, when the first send is
   accepted or refused after the second was queued or accepted, then the result is that of the second send.
10. **Record lost** (R2): given the job row is gone and no acceptance was recorded, then the result is "not known".
11. **Refusals**: a member without the invite right gets 403. An invitation of another organization and an invitation
    that does not exist both get 404 with the same body.

## Permissions and isolation

- Who may do it: the same as sending an invitation again (team administrator with `members:invite`).
- Another organization: 404, and the invitation and its job are read by organization and invitation together. The 404
  has the same body as for an unknown invitation, so it does not say that the invitation exists elsewhere.
- What could be abused: reading the network through the reason (R4, five reasons only: `unreachable`,
  `sign_in_refused`, `certificate`, `message_refused`, `failed`); reading the mail server's reply (never returned).
  The time a refusal takes is not hidden, as in the existing connection tests.
- Audit: none, it is a read. Creating and sending again are audited already.

## Data

- Migration: one nullable column on `tenant_invitations`, `email_accepted_at`, without a default. No row is changed and
  the table is not rewritten. The down migration drops it.
- Written by the worker after the mail server accepted, only while the invitation still has the token that was mailed:
  every new send rotates the token, so an older send matches nothing. Every new send also sets the column to NULL, in
  the same transaction that rotates the token and queues the mail. A send that was skipped because no mail server is
  set up is not an acceptance and writes nothing.
- The state, in this order: the column is set, `handed_over`; else the newest `durable_jobs` row of the invitation:
  `dead` is `given_up`, `pending` with an error is `refused`, any other is `sending`; else `not_configured` when no
  mail server is set up now; else `unknown`. The worker stores the reason code in front of the error; a row without a
  code reads as `failed`.
- Existing data: older invitations read as `unknown`. When the token changes, the unsent and the given-up mail of the
  old token are removed: their link no longer works and their result is not the new one's.
- Size: one row at most per invitation, read by organization through the existing index.

## Interface

- `GET /api/v1/tenants/{tenant}/invitations/{invitationId}/email` answers
  `{"state": "sending|handed_over|refused|given_up|not_configured|unknown", "reason": "..."}`.
- The dialog asks every 2 seconds, for 20 seconds at most, only while it shows a new invitation. After
  "Resend email" the page asks the same way and shows the result as a notice.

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
| R1, R2, R3 | state from column and job row, in the store's database test, one case per state |
| R2 | worker test: accepted writes the record; refused and skipped do not |
| R6 | database test: the acceptance of an older token changes nothing; sending again clears the record |
| R4 | reason mapping, unit test with both errors |
| R1, R5 | invite dialog test, one per state |
| Isolation | route test: a member gets 403; another organization and an unknown invitation get the same 404 body |
