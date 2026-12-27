# Personal email

Spec: [personal-email](../specs/personal-email.md). This page describes what is built.

People get an email when work is assigned to them, their request is decided, a fix of theirs is
verified or needs more work, a finding they fixed comes back, or something of theirs is due within
3 days or overdue. A task given to a team reaches its members. Findings given out by an assignment
rule or by "assign to owners" are mailed only for their deadlines, and an assignment in a pentest
campaign shows in the bell only.

## What an email contains

What happened and how often ("3 items were assigned to you"), up to 10 links, and a link to My work.
Never a title, a CVE, an asset, a severity, a comment or a reason. The links are plain page addresses
that need a sign-in. The language is the person's.

## Who gets it

- The organization has it on (Settings > Notifications, `settings:write`, audited as
  `tenant.work_email_updated`) and the person has not switched theirs off (Account > Notifications).
- Not to the person who did it themselves, not for a kind they muted or below their minimum
  severity, and not when they opened the notice before the email went out.
- At sending, the item is checked again: an active member who can open it now. An assignment and a
  deadline also need the item to be on them still, as its assignee or as a member of an active team it
  is assigned to. Anything else is dropped. When a check itself fails, nothing is sent and the events
  wait for the next run.

New organizations start on. An organization from before the upgrade starts off and its administrators
see one notice with a button; only what happens after turning it on is emailed. The notice is on every
page, so `GET /me/bootstrap` says whether it is due (`work_email_notice`), to those who may decide and
without the setting itself. Only the notification settings page asks for the setting.

The person of an AI check gets e-mail of its own when the check waits for them or is done, by the same
switches and with counts only. It is no part of the queue and the limits below; see R35 of
[AI check of findings](../specs/ai-check-findings.md). The `ai-check-email` controller sends it.

## Limits

Events wait 5 minutes and go out together. One person gets at most one email every 30 minutes and 8
in 24 hours from one organization. An event that waited 72 hours is deleted. An item is given up after
3 tries that failed, at the mail server or at a check.

## Flow

1. The services that change findings and tasks call `workmail.Service.Tell`, which writes ids to
   `work_email_queue`. One waiting row per person, kind and item. Telling is best effort: it never
   fails the change itself.
2. Every 10 minutes `EnqueueDueSoon` reads the findings that came within 3 days of their deadline.
   It reads that range of `idx_findings_sla_breach_due`, not all findings.
3. The SLA pass (`sla-escalation`, every 15 minutes) queues the overdue ones in the transaction that
   announces the breach, so nothing searches for them. An overdue email can therefore come up to 15
   minutes after the deadline, and a finding that was overdue before someone got it brings only the
   email about the assignment. Each organization is queued behind its own savepoint with a short lock
   wait: when that fails, only this email is lost (the log names the organization) and the breach is
   announced all the same.
4. Both steps mark each finding in `work_email_due_sent`, once per person and SLA clock. They leave
   out people who cannot get email now (not active, no address, switched off) and findings that are
   held, hidden as out of scope, only on a branch, already marked as fixed or without a running
   deadline. Hidden is the stored state of [out of scope](out-of-scope.md), checked again when the
   email is sent: "do not scan" hides nothing, so those findings are mailed. What was left out is not
   sent later when the asset comes back.
5. The `work-email` controller runs every minute, for up to 200 people, the longest waiting first. It
   asks once per organization whether there is a mail server and selects only people of those that have
   one. A server that fails 3 times in a row (connection, sign-in, sender) is left alone for that run
   and its places go to others; a refused mailbox is not a failure of the server.
   So an organization without a working mail server never holds up another.
6. It takes a person's turn with a row in `work_email_sends` under a lock, so several workers never
   send twice, checks each item and sends. When a check or the send fails, also because the server is
   stopping, the entries wait again and the row goes. Only a process that is killed between taking the
   turn and sending loses that one email: we prefer none to two.
7. Rows are deleted 7 days after they are done, or after 72 hours when they still wait.

## Data

`work_email_settings`, `work_email_queue`, `work_email_sends`, `work_email_due_sent` (all with
row-level security), and `notification_preferences.work_email`. The queue holds ids and the kind of
event, no text and no addresses.

## API

| Route | Who |
| --- | --- |
| `GET /api/v1/organization/settings/work-email` | administrators with `settings:read` |
| `PUT /api/v1/organization/settings/work-email` (`enabled` or `dismiss_notice`) | administrators with `settings:write` |
| `GET /api/v1/me/bootstrap` (`work_email_notice`) | administrators with `settings:write`; left out for others |
| `PUT /api/v1/notifications/preferences` (`work_email`) | each person, their own |
