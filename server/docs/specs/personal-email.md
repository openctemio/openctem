# Personal e-mail about your work

- Status: Agreed
- Design: none

## Problem

A person learns about new work only from the bell inside the product. Someone
who does not have it open all day misses assignments, answers and deadlines.
Solved when they get a short e-mail, can turn it off, and are never flooded.

## Requirements

- **R1.** These events e-mail the person they concern: someone or a
  workflow assigns a finding to them; a task is assigned to them or their team; their request is approved or
  rejected; their fix is verified or rejected; a finding of theirs
  regressed; a finding of theirs is due in 3 days; it became overdue.
- **R2.** An e-mail says what happened, how many items, the organization, and a
  link to each item. It never contains a finding or task title, CVE, asset,
  severity, evidence, comment text, reason or secret.
- **R3.** Links need a normal sign-in. No link does anything by itself.
- **R4.** Each item is checked when the e-mail is sent: the person is an active
  member with an active account and can open the item now. An assignment, a
  near deadline and an overdue one also need the item to be on them still: as
  its assignee, or as a member of an active team it is assigned to. Otherwise
  that item is left out; with none left, nothing is sent. A check that fails
  sends nothing and is made again, up to 3 times.
- **R5.** Events are collected for 5 minutes, then sent as one e-mail. A person
  gets at most one e-mail per 30 minutes and 8 per day for each organization.
  What does not fit waits for the next one.
- **R6.** An e-mail lists at most 10 links, then "and N more" with a link to My
  work.
- **R7.** Something already read in the product, or older than 3 days, is not
  e-mailed. What waited 3 days is deleted.
- **R8.** Nobody is e-mailed about their own action.
- **R9.** Each person has one switch, "Email me about my work". Muted types and
  the minimum severity they chose for the bell also apply.
- **R10.** An administrator turns personal e-mail on or off for the organization.
  It is on for an organization created after the upgrade and off for one that
  existed before. In the latter, administrators see one notice with a button to
  turn it on; it goes away once acted on or dismissed.
- **R11.** Only events after the moment it was turned on are e-mailed. A finding
  already overdue or inside its last 3 days at that moment causes none.
- **R12.** Due and overdue are sent once per person and SLA clock. Someone who
  gets the finding, or joins its team, within the last 3 days hears about the
  deadline then. Someone who gets it when it is overdue already hears about the
  assignment only.
- **R13.** Without a working mail server nothing is sent and no work fails, and
  the e-mail of other organizations goes out as always. An
  organization's own mail server is never replaced by the platform's.
- **R14.** The bell shows a notice to whoever may open the finding, including an
  assignee who does not hold its asset.
- **R15.** A held finding sends no e-mail, nor does one hidden as out of scope (its
  asset is not ours, retired or archived; "do not scan" hides nothing). What was
  left out is not sent later when the asset comes back; new reminders are. A
  paused deadline sends neither a due nor an overdue e-mail.

## Acceptance scenarios

1. **Assigned** (R1, R2)
   - When a colleague assigns a finding to Lan
   - Then after 5 minutes she gets one e-mail with a link, and its subject, HTML
     and text contain none of the finding's title, CVE, asset or severity
2. **Bulk assign** (R5, R6)
   - When 400 findings are assigned to her at once
   - Then she gets one e-mail with 10 links and "and 390 more"
3. **Steady stream** (R5)
   - When something happens every minute for a day
   - Then she gets no more than 8 e-mails
4. **Lost access** (R4)
   - Given a queued event
   - When she loses access to the finding, is suspended, leaves, or the finding
     is reassigned before sending
   - Then that item is not in any e-mail
5. **Team** (R1, R4)
   - When a task is assigned to a team
   - Then each active member who can open it gets one, and others none
6. **Switched off** (R9, R10)
   - When she, or the organization, turned it off before sending
   - Then nothing is sent
7. **Read first** (R7)
   - When she opens the notice within the 5 minutes
   - Then no e-mail is sent
8. **Two servers** (R5)
   - When two workers run at once
   - Then each event is e-mailed once
9. **Upgrade** (R10, R11)
   - Given an existing organization with 5,000 findings already overdue
   - When the new version starts
   - Then nobody is e-mailed, and its administrators see one notice
   - And when an administrator turns personal e-mail on, nobody is e-mailed about
     those findings or about anything that happened before that moment
10. **Turning it on** (R10)
    - When a member without `settings:write` calls the switch
    - Then it answers 403 and nothing changes
11. **Hidden or paused** (R15)
    - Given a queued event on a finding
    - When the finding is hidden as out of scope before sending
    - Then that item is not in any e-mail, also not after the asset comes back
    - And its next reminder comes as always
    - And a finding whose asset is marked "do not scan" gets its e-mails
    - And a finding whose deadline is paused sends no due or overdue e-mail
12. **No mail server** (R13)
    - Given 200 people of an organization without a mail server who wait longest
    - When one person of another organization has something waiting
    - Then that person gets the e-mail in the same run
13. **A check fails** (R4)
    - When the database fails once while an e-mail is checked
    - Then nothing is sent, and the same events are in the next one

## Permissions and isolation

- Who may change it: each person their own switch; `settings:write` for the
  organization, audited.
- Data scope: checked at sending with the rule that opens the item, including
  pentest campaign membership.
- Another organization: a queue row belongs to one organization and one member;
  an e-mail never mixes organizations.
- Abuse: flooding someone by assigning is held by R5; a wrong or
  former mailbox learns only that there is work, by R2 and R4.
- Audit: the settings. Sent e-mails are counted in metrics, without addresses in
  logs.

## Data

- Migration: a queue table with ids and the kind of event only, two columns for
  the switches, one with the time it was turned on. Rows are deleted 7 days after they are done.
- Existing data: unchanged.
- Size: planned for 100,000 waiting rows; the claim query uses a partial index
  and its plan is recorded in the pull request.

## Interface

- Account settings, Notifications: "Email me about my work".
- Organization settings, Notifications: "Personal email". Both
  are shown in English and Vietnamese.
- Subject: "3 updates for you in Example Org". E-mails follow the person's
  language.

## Out of scope

- A daily or weekly digest, chat messages, and actions by e-mail or reply.
- Mentions: the product has none yet. They bring their own e-mail with them.
- Findings given out in bulk by an assignment rule or by "assign to owners",
  to a person or a team: nobody is told about them in the bell either. A
  bundled notice comes separately. Their deadlines are e-mailed.
- Findings of a pentest campaign assigned to a member: the bell only.
- Approvers' request e-mails, which stay as they are.

## Open questions

| Question | Answer |
|---|---|
| Q1. On by default, also for existing organizations? | On for new organizations. Off for existing ones until an administrator turns it on (R10): an upgrade does not start mailing people. |
| Q2. Finding title, severity and asset name in the e-mail? | No (R2). |

## Tests

| Requirement | Test |
|---|---|
| R1 | `internal/infra/http/routes` `TestWorkMailEvents_Finding_DB`, `TestWorkMailEvents_Batches_DB`, `TestWorkMailEvents_RequestDecided_DB`; `internal/app/remediation` `TestTaskNewOwner_WorkMail` |
| R2, R3, R6 | `internal/app/auth` `TestSendWorkMail_SaysWhatHappenedAndLinks`, `TestSendWorkMail_OneUpdateAndVietnamese`; `internal/app/workmail` `TestRun_ManyAssignmentsAreOneMail` |
| R4, R7, R9, R11 | `internal/app/workmail` `TestRun_LeavesOut`, `TestRun_BellOffStillMails`, `TestRun_FailedCheckIsMadeAgain`, `TestRun_Prunes`; `internal/infra/postgres` `TestWorkMail_Recipient_DB`, `TestWorkMail_LeaveOut_DB`, `TestWorkMail_NoLongerTheirs_DB`; `internal/app/participation` `TestCanOpen_AnErrorIsNotANo`; `internal/infra/http/routes` `TestWorkEmailPreference_DB` |
| R5 | `internal/infra/postgres` `TestWorkMail_QueueAndHold_DB`, `TestWorkMail_Limits_DB`, `TestWorkMail_TwoWorkers_DB`, `TestWorkMail_ReleaseAndReturn_DB` |
| R8 | `internal/app/workmail` `TestTell_NeverTheActor` |
| R10 | `internal/infra/http/routes` `TestWorkEmailSettings_DB`, `TestBootstrap_WorkEmailNotice_DB`; `internal/infra/http/handler` `TestBootstrap_WorkEmailNotice`; `web/src/features/work-email/__tests__/work-email.test.tsx` |
| R12, R15 | `internal/infra/postgres` `TestWorkMail_Due_DB`, `TestWorkMail_DueSoonReadsTheDeadlineIndex_DB`; `internal/infra/controller` `TestSLAEscalation_QueuesOverdueMailOnce_DB` |
| R13 | `internal/app/workmail` `TestRun_SendsNothing`, `TestRun_FailedSendIsTriedAgain`, `TestRun_ARefusingServerDoesNotHoldUpOthers`, `TestRun_ARefusedMailboxIsNotTheServer`; `pkg/email` `TestSend_RecipientRefusedOrServerFailed`; `internal/infra/postgres` `TestWorkMail_NoServerDoesNotHoldUpOthers_DB`; `internal/app/auth` `TestWorkMail_OwnRelayIsNeverReplaced`, `TestWorkMailError_KindAndNoAddress` |
| R14 | `internal/infra/http/routes` `TestBell_AssigneeWithoutTheAsset_DB` |
