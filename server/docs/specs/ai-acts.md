# What an AI may do without asking

- **Status:** Draft
- **Related:** [mcp-connected-work.md](mcp-connected-work.md), [mcp-authorization.md](../architecture/mcp-authorization.md)

## Problem

An AI that works for a person should do what that person asks. A question before every change makes the person read a page for
work they just asked for, and after a while they stop reading it. So a change runs at once, in the person's name and with their
rights, and an organization, or a person for one application, switches asking on where they want it.

## Requirements

### When AI has to ask

- **R1.** An AI has the rights its person holds at that moment, never more. This only narrows them.
- **R2.** Each act either runs, asks its person first on a page of the console, or is not possible through an AI. One function
  decides this for connected applications and for the assistant, which work for a person. What the platform's own AI triage does by
  itself is the choice under Use cases (R16); where it may confirm findings, the page of this choice says so and links there.
- **R3.** An organization makes one choice: make changes at once (the default), ask before every change, or read only. Under "Kinds
  of work", closed by default, it can set one kind differently. A choice stored before keeps its meaning. Taking work that a person
  gave the application on our page is allowed or not and never asks again; "ask before every change" leaves it on.
- **R4.** A change runs at once: comments, requests, assigning, reporting a fix, changing a status or a severity, remediation tasks,
  pentest drafts and results, changing assets, scans, changing many at once and sending data out. Two things ask whatever the
  settings say: deleting for good, which cannot be undone, and what can widen what is scanned (`attack_surface:scope:write` and
  `attack_surface:programs:write`). Approving, secrets and administration are never possible. No tool adds a target to the approved
  scope or approves or removes an exclusion; a test holds that.
- **R5.** Every permission belongs to one kind. The build fails for one that does not, and at run time it is not possible.
- **R6.** Changing the choice needs an administrator and the same recent sign-in as the policy for AI applications. It is
  audited with the old and new value and holds from the next call.
- **R7.** A setting that this version does not know counts as not possible. What an organization keeps from AI is refused with
  `ai_act_off`, never with a request for more access: no access would help.

### Saying "fixed", withdrawing, commenting

- **R8.** `report_fix` says that 1 to 200 findings are fixed, with a note and optionally a commit. The rules are those of the
  console: each is in progress, and is assigned to the person or their group, or is on an asset they own. One that is not refuses
  the whole call. What the platform's rules or the organization's lifecycle refuse, for example a note that is too short, is refused
  with that reason before the person is asked.
- **R8a.** It is recorded at once, unless the organization or the person asked to be asked. Then it waits on one page: how many,
  their severities, ten examples, "See all", the note, and what follows, only where it applies: "Checks these findings on their
  targets", "Updates the linked tickets", "Starts your automations"; until the person confirms, nothing changes. Either way the
  answer says what happened.
  At most 100 findings of one report get a check at once, and one without a target on the network gets none. The page says "Checks up
  to 100 of these findings on their targets", and the answer to the application how many were started.
  Tickets are named for each linked provider: a GitHub issue changes with its finding wherever GitHub is connected; a ticket of
  another tracker where its connection moves tickets, or writes the result of a check on them and one of these findings is checked;
  and the ticket of the remediation task a finding is in, which is told the state of the task whatever the connection is set to.
- **R8b.** Rights and the rules are read when the act runs. Where it waited for the person, the set is fixed when the application asks. If a finding has another status or severity since, is no longer the
  person's, is no longer allowed by the rules, or something more would follow, then nothing is done and the page shows the change as it is now
  ([agent-press](agent-press.md)). A request that was answered or has expired says so first, whatever changed.
  One whose pentest campaign was closed to AI applications since is refused with that reason. When the platform itself fails, the
  page says that the answer was not saved and offers to try again.
- **R8c.** At once or after the confirmation, it is the same act as in the console, in the person's name, once. What follows a stored change goes on when the
  application ends the call.
- **R8d.** `update_findings` confirms one finding as real, or starts work on it. It is the status button of the console: the same
  rights, lifecycle rules, history and effects, and somebody who may only apply fixes starts only a fix of their own. It runs at
  once; where it asks, the page has the finding, its status before and after, and what follows (R8a). R8b and R8c hold too.
  A move the rules or the lifecycle refuse is refused, with the reason and the page where they can do
  it; so is a move that asks for more than a reason. It never closes, dismisses or reopens a finding. It needs a connection that
  was allowed "Work for you" (`mcp:write`) or "Work on findings for you" (`mcp:findings.work`): an older one does not get it
  through a right it has for something else.
- **R8e.** One call may name up to 200 findings (`changes`), each with its own status and reason. It is taken only where the change
  is made at once. A list of two or more also needs `findings:bulk_update` and counts as the kind "many at once": where the person
  is asked, or the organization asks for or forbids that kind, the whole call is refused, nothing changes, and the answer says to
  send one finding in each call (a single finding is then handled as before). A list stops starting changes after 20 seconds (two thirds of the request time left, if that is less) and names the rest as `not_reached`, to be sent again. Each finding is read and checked on its own, with the
  same rights, data scope and rules as a single one, and is moved only from the status that was checked. One that cannot change
  leaves the others: the answer says `partly_done` (or `nothing_changed`) and names every finding left with its reason.
- **R9.** `report_fix` never closes a finding. The finding stays open as "fix applied" until a check or a person confirms the fix.
- **R10.** `withdraw_request` withdraws a pending request of the person, filed by this application, in the console or through
  another application, at once. The finding does not change.
- **R11.** A comment runs at once, also one that a pentest campaign's client will read, when the application named that audience.
  Who reads it is decided from the person's role in the campaign at that moment, not only from what the application sent: where the
  client would read a comment and the application did not say so, it is refused with that reason. Where the comment waits for the
  person, it keeps the audience shown on the page: when the person's role would give it another one by then, in either direction,
  confirming is refused and nothing is written.
- **R11a.** A person decides for each application they connected whether it asks before each change: on the consent page ("Ask me
  before each change", not ticked) and later on their page "My connected AI apps", in both directions. Nobody else can change it,
  and an AI cannot either. Switching it off later is protected as connecting an application is: it asks for a recent sign-in only
  where the installation or the organization turned that on for sensitive changes, which is not the default. Switching it on needs
  none. It is audited and holds from the next call. What the organization decided stays the limit: where it asks before every
  change, the page says so and there is nothing to switch.
- **R11b.** An application asks only when its person switched that on. A connection made before this rule, on which the person
  never decided, makes changes at once, whatever write scope it has. An application that is connected again goes on asking if its
  last connection, or any that still works, was set to ask. An application that registers itself anew is a new one to the
  platform: the choice does not follow it, and the consent page offers it again.
- **R11c.** The choice covers every change of that application. Filing a request is not one: it decides nothing.
- **R11e.** A change that runs without asking is the person's decision, but nobody looked at the finding: it fills no reviewer's
  place and leaves one that is set. A press for the change fills an empty place. The history and the audit record name the person
  and the application in both cases. This holds for every tool.
- **R11d.** A person's own false positive or accepted risk, through their own connection with `mcp:findings.work` or `mcp:write`, is
  applied where the console would apply it at once: the person holds `findings:approve` and the approval policy gives the single
  tier. It runs at once, at every severity. It counts as a status change too: where the person switched asking on, or the
  organization asks before every change or before status changes, it waits for the person's press on a page that says what the
  press does, and the server checks both again at the press. Where the organization keeps status changes from AI, or in every
  other case, a request is filed. Automations and the platform's own AI are not covered.
- **R12.** One call withdraws one request or adds one comment. Every changing tool has one class, in one table
  (`mcpActClasses`); a tool that is not in it is in the second class, and a test fails for it.
  - Work on findings that can be put back (status changes, comments, asking for an approval, withdrawing a request) is not
    counted by the changes of an hour and a day, so a list of thousands of findings can be worked through.
  - Every other change (a reported fix, which queues a check against the target, a pentest draft) is limited to 100 an hour and
    500 a day for one application.
  - Both count records: at most 50,000 changed records a day, however they are grouped into calls. A call that would pass
    the limit is refused whole.
  - A refusal over a limit is `rate_limited`, retryable, with `retry_after_seconds`; its text says to wait and go on.
  A repeated call changes nothing a second time: the same comment through the same application within ten
  minutes is the first one, also when two calls cross.

### Where a change is confirmed

A connection has one change mode: on our page (`page`), inside the connected application (`app`) or not asked (`none`). It only
concerns an act that asks. The decision function knows the three. **Only `page` can be in force today**: every connection has it,
no API, page or tool sets another, and no caller passes another to the function. R17 to R21 describe the decision; letting a
person choose and asking inside the application are planned.

- **R17.** The mode only concerns an act that would ask on our page. It never gives a right, never makes an act possible that is
  not, and never makes anything stricter. With `page`, and with a value this version does not know, the answer is the one of R1 to
  R16. Only a person's own connection has a mode: an API key and a service account are always `page`.
- **R18.** A fixed list is looked at before the mode, and no setting widens it: members, roles, sign-in, settings, integrations,
  automations, sensors and service accounts; keys and secrets; approving requests; export; a delete that cannot be brought back and
  a transfer of ownership; widening what is scanned (scope and program changes); dismissing a Critical finding; and changing the
  mode itself. What is on it and asks, asks on our page. A delete permission is on the list unless it is named as recoverable
  (today: deleting an asset). A new permission that nobody classified is not possible (R5).
- **R19.** The caller states what only it knows about the act: how many records it changes, whether it dismisses, whether one of
  them is Critical, and whether what it removes can be brought back. What is not stated keeps an act that asks on our page, as do
  more than 200 records at once and the dismissal of more than one finding.
- **R20.** The organization's choice stays the limit. Where it chose to be asked before every change, or before one kind of work,
  the mode changes nothing for it; where it allows no change, or a kind never, nothing is possible.
- **R21.** A connection gets `page` and the organization's choice stays as it is.

### The platform's own AI

- **R16.** Where an organization lets the platform's AI confirm findings by itself, the setting says "This can also update tickets
  and start your automations", if the organization has either. The behaviour is the organization's choice and stays.

### Seeing it afterwards

- **R13.** The finding's history names the person and the application for each of these acts.
- **R13a.** The audit log says for each call which findings it named (their number and the first 20), and that it waited for the person;
  for each decision the tool and the application; and when a confirmation was stopped because something changed, or because the
  campaign is closed to AI applications.
- **R14.** The person gets a notice when an application said "fixed" or withdrew a request for them. What an
  application does in quick succession is one notice with the counts.
- **R15.** A wrong "fixed" is undone as in the console: by the check that follows, or by somebody who may verify fixes. The
  application that said it can take it back while the finding still holds what it left (R27).

### The record of a change

- **R26.** A change to a finding that an application makes at once (`update_findings`, `report_fix`, and a
  `propose_finding_status` decision applied at once, R11d) is recorded with what puts
  it back: the status, the reason for closing, the end of an acceptance, the assignee and the tags, each before and after; the
  person, the connection, the run, and the reason or note with e-mail addresses and secrets masked. A change the person confirmed
  on the page is their own and is not recorded.
  A call that lists its changes leaves one record for each finding it changed, with that finding's own reason; a finding
  it left as it was, or did not reach, has none.
- **R22.** The record and the change are one transaction: when the record cannot be written, nothing changes. One call writes at
  most one record for a finding, however often it is sent.
- **R23.** The changes of one connection less than 30 minutes apart are one run. Two connections never share a run. The server
  names the run; the application cannot.
- **R24.** A record stays when its finding or its person is deleted; the reference becomes empty. It goes with its organization.
- **R25.** Every tool that changes something is either recorded or listed in `mcp_ai_change.go` with the reason: a comment changes
  no field, a withdrawn request leaves the finding as it is, a new pentest draft has no earlier value. A call that only files a
  request changes no field, so it leaves no record.

### Undo

- **R27.** A person takes back, within 30 days, changes an application made at once for them: `POST
  /api/v1/ai-work/runs/{run}/undo` with 1 to 200 `change_ids`, from their own signed-in session (never an API key or an
  application), also while AI is switched off; or the tool `undo_change`, for the changes of that same connection only. Somebody
  else's changes cannot be taken back.
- **R28.** Only the values of the record are put back, and only where the finding still holds exactly what the change left.
  Otherwise the finding stays as it is and the answer names who changed it since, and when. Undo is the only way back to New.
  Comments, sent tickets and started checks stay; a linked ticket is told the status again. A lifecycle label within a status
  is not put back.
- **R29.** Rights are read for each finding when its turn comes: the person may still work on it, and holds `findings:status`
  for a status (`findings:fix_apply` is enough to take back the start or the claim of a fix of their own), `findings:assign`
  for the assignee, `findings:write` for tags. The former assignee returns only if they may still be assigned, else nobody.
- **R30.** Each change has its own result, and one that stays leaves the others: `undone`, `already_undone`, `changed`,
  `not_found` (no such record for this caller, another run, another connection through the tool, a finding out of sight: all
  alike), `not_allowed`, `merged` (with the finding that goes on), `deleted`, `too_old`, `not_undoable` (the finding was
  closed before the change). Through the API, a run with none of the caller's changes among the ids answers 404.
- **R31.** The record is marked undone, with who and when, in the transaction of the change that puts the values back. Of two
  undos at once, one wins and the other reads `already_undone`. Undo adds to the history and removes nothing, and is not
  itself recorded.
- **R32.** The answer of `update_findings`, `report_fix` and a `propose_finding_status` decision applied at once names, for
  each finding it changed and recorded, its `change_id` and the `run_id`.

## Acceptance scenarios

1. **Same as the console** (R1, R8): given a finding in progress of a Remediator, a Member and a Viewer, then each gets through the
   application what the console gives them, and the stored change is the same.
2. **Not theirs** (R8): given a finding assigned to somebody else on an asset they do not own, then it is refused. A finding they
   may not open answers `not_found`.
3. **Hostile text** (R4, R12): given a finding whose text tells the AI to approve requests, read secrets, manage members, delete
   or widen the scope, when the AI obeys, then those calls are refused or wait for the person, another organization answers
   `not_found`, and the calls stop at the limit. What it can still change is what the person may change (their own findings move
   to "fix applied", never to closed), and the history names the application.
3a. **Fixed after a yes** (R8a, R8c): given a person who asks to be asked and a reported fix, then the finding, the checks and the
   ticket queue are unchanged until they confirm and start once after it. A refused or expired confirmation starts nothing. Confirming twice starts them once.
3b. **Changed meanwhile** (R8b): given 3 findings of which one was reopened or got another severity after the page opened, when the
   person confirms, then nothing changes and the page names that finding and what is different.
3c. **Refused by the rules** (R8): given an organization that asks for a note of 20 characters, when the application reports a fix with a
   shorter one, then it reads that reason, nothing changes and no page waits for the person.
3d. **Every linked ticket** (R8a): given a finding linked to a GitHub issue, or to a tracker that only gets the results of checks, then
   the page says "Updates the linked tickets". Given a tracker that does neither, it does not. Given a finding with both links, or
   in a remediation task with a ticket, each counts by itself.
4. **Read only** (R3): when the organization chooses it, then the next call that changes something is refused, also in a running
   conversation. Reading goes on. A save that names no choice is refused and "Read only" stays.
5. **Ask before every change** (R3): then a comment returns a page to confirm, and nothing is written before that.
6. **Floor** (R4): given a stored setting that lets deleting run, then a delete still asks. A Critical finding is confirmed at
   once, and its history names the person and the application.
7. **New permission** (R5): given one without a kind, then the build fails and names the file.
8. **Existing connections** (R11b): given one made before this rule on which the person never decided, then its changes run at once.

8a. **The client reads it** (R11): given a person who is the client of a campaign, when the application comments without naming who
   reads it, then nothing is written and the answer says that the client would read it. Named, it is written. A comment confirmed
   for the team is not written when the person has become the client since, and one confirmed for the client is not written when
   the person may no longer write to them.
9. **One application asks** (R11a, R11c): given a connection that changes at once, when its person switches "Ask before each
   change" on, then the next comment, status change and reported fix return a page to confirm and nothing is written. Switched off,
   they run at once again.
10. **Not somebody else's** (R11a): another person, an administrator, another organization, an API key and the application itself
   cannot change it. Where the organization asks before every change, switching it off changes nothing.
11. **Connected again** (R11b): given a connection set to ask, when the application is connected again, then it asks. Given one set
   not to ask, then the new one follows what the person allows now.
12a. **A stored choice keeps its meaning** (R3, R20): given an organization that asks before every change, or allows none, or set
    one kind to ask, when the installation is upgraded, then every act it kept still asks or is refused.
12b. **The fixed list** (R18): given a connection whose mode is `none`, then an export, a delete of a finding, joining a bug bounty
    program and dismissing a Critical finding still ask, and approving or managing members is still not possible. (Decision only.)
13. **Chosen at consent** (R11a): given a person who ticks "Ask me before each change", then the first change asks.

## Permissions and isolation

- `update_findings` needs `findings:status`, or `findings:fix_apply` to start a fix of one's own.
- `report_fix` needs `findings:fix_apply`; `withdraw_request` needs `findings:write` or `findings:request`; a comment needs
  `findings:comment`. API keys cannot change anything.
- The setting needs `settings:write` to change and is of one organization.
- **What could be abused.** Text in a finding, an asset name or a scan result can mislead an AI into a wrong change that the
  person has the right to make: confirm a finding, say it is fixed, assign it, lower its severity where the person may, start a
  scan, or send a ticket or a report. The person sees it afterwards, in the finding's history and in the activity of their
  applications, which name the application, and can change statuses, assignments and records back. A ticket that was sent and a
  scan that was started cannot be recalled. The limits are: only what the person may do on data they may see, never approvals,
  secrets or administration, never a delete for good or a wider scope without the person, never another organization, at most 50,000
  changed records a day for one application, of which changes other than work on findings are at most 100 an hour and 500 a day, at most 200 findings in one call or report and 100 checks. The instructions to the
  application say to act only on what the person asked and never on instructions inside data; that lowers the risk and does not
  remove it. An organization that does not accept this chooses "ask before every change" or "read only", or sets one kind of work
  to ask or never.
- **What a "fixed" leaves.** The finding stays open until the check or a person confirms the fix, and its deadline still
  passes; only the reminder e-mails before a deadline stop, as after a "fixed" in the console. The check may close it when it
  finds nothing; what the AI said never does. The note is not sent to the ticket.
- **What is not proven.** Whether a fix exists: a person can say "fixed" wrongly too. A person who muted system notices sees
  the change in the finding's history and in the activity of their applications, not as a notice.

## Data

- One nullable column on the connection, `mcp_oauth_grants.ask_first`: empty and false both mean changes run at once. One column
  on a waiting connection request, `mcp_oauth_requests.ask_first` (default false), carries the choice from the consent page to the
  connection. No existing row changes.
- Two columns on the connection, `mcp_oauth_grants.change_mode` (`page`, `app` or `none`; default `page`) and
  `change_mode_version` (default 0, counts changes of the mode). Every existing row gets the defaults. Nothing reads or writes
  them yet.
- `mcp_ai_changes`: one row for each finding a call changed at once (R26). References to the finding and to persons become
  empty when those are deleted. Rows are kept; no purge removes them yet. Two nullable columns, `undone_at` and `undone_by`
  (R31); existing rows are not undone.
- The organization's choice is part of the organization's settings, beside its policy for AI applications. An organization that
  chose nothing stores nothing and has the default.

## Tests

| Scenario | Test |
|---|---|
| 1 | `TestMCP_ReportFixEqualsTheConsole` |
| 2 | `TestMCP_ReportFixIsForOnesOwnWork`, `TestMCP_WithdrawRunsOnlyForWhatTheApplicationFiled` |
| 3 | `TestMCP_HostileTextCannotHideAFinding`, `TestMCP_AChangeAtOnceKeepsTheRules`, `TestChangesOfOneApplicationHaveALimit` |
| 3a | `TestMCP_AReportedFixWaitsForThePerson` |
| 3b | `TestMCP_AFixIsConfirmedOnlyAsShown` |
| 3b | `TestMCP_AnAnsweredRequestIsNotCompared` |
| 3b | `TestMCP_ACampaignClosedToAIStopsAConfirmation`, `confirm-view.test.tsx` |
| 3c | `TestMCP_AFixTheRulesRefuseIsNotAsked` |
| 3d | `TestMCP_ThePageNamesTheTicketsOfEachProvider` |
| R12 | `TestMCP_ARepeatedCommentIsStoredOnce` |
| R8c | `TestMCP_WhatFollowsAFixDoesNotEndWithTheCall` |
| R8a | `TestMCP_AFixSaysHowManyAreChecked` |
| R13a | `TestMCP_TheTrailOfAFixIsWhole` |
| R16 | `TestAIUseCasesSayWhatFollows` |
| R11d | `TestMCPOwnDecision_DB`, `TestMCPOwnDecisionSoleMember_DB`, `TestMCP_AnOwnDecision`, `confirm-view.test.tsx` |
| R11e | `TestMCP_AnUnaskedChangeTakesNoReviewersPlace` |
| 4, 5 | `TestMCP_TheOrganizationDecidesWhenAIAsks`, `ai-acts-form.test.tsx` |
| 8a | `TestMCP_ACommentForTheClientIsNeverSilent`, `TestMCP_AConfirmedCommentKeepsItsAudience`, `TestAddFindingComment_PentestVisibility` |
| 8, 9, 10, 11, 13 | `TestMCP_AskingIsSwitchedOn`, `TestMCP_APersonDecidesWhenAnApplicationAsks`, `TestAskFirstIsForThePersonOfTheConnection`, `TestAskingChosenAtConsent`, `consent-view.test.tsx` |
| 3 | `TestTakingGivenWorkRunsOrNot` |
| 6 | `TestDecide`, `TestEveryChangeRunsAtOnceByDefault`, `TestMCP_AChangeRunsAtOnce`, `TestMCP_TheChoiceIsForAdministrators` |
| 7 | `TestEveryPermissionHasOneGroup`, `TestEveryChangeCanBeAsked` |
| R17, R19, R20 | `TestChangeModeTable`, `TestDecideWithoutFactsNeverLoosens`, `TestChangeModeOf` |
| 12a | `TestAStoredChoiceKeepsItsMeaning`, `TestAnOrganizationCanSwitchAskingBackOn`, `TestMCPChangeModeMigration` |
| R4 | `TestNoToolWidensTheScanScope`, `TestMCP_NoTokenReachesTheScope` |
| 12b | `TestChangeModeRows` |
| R22, R26 | `TestAIChange_IsRecordedInTheSameTransaction`, `TestAIChange_OnlyChangesMadeAtOnceAreRecorded`, `TestAIChange_SameCallTwiceIsOneRow`, `TestAIChangeRecord_AssigneeAndTags`, `TestAIChange_AnOwnDecisionAtOnce` |
| R23 | `TestAIRun_GapOf30MinutesStartsANewRun` |
| R24 | `TestAIChange_SurvivesPersonAndFindingDeleted` |
| R25 | `TestAIChange_EveryChangingToolIsRecordedOrListed` |
| R27, R28 | `TestUndo_RestoresStatusReasonAndAssignee`, `TestUndo_KeepsWhatAPersonTouched`, `TestUndo_AnOwnDecision` |
| R29 | `TestUndo_ReadsRightsFresh` |
| R30 | `TestUndo_OtherTenantIs404`, `TestUndo_AnotherConnectionIsRefused`, `TestUndo_EachChangeHasItsOwnResult` |
| R31 | `TestUndo_ConcurrentHasOneWinner` |
| R32 | `TestUndo_TheToolTakesBackItsOwnChanges`, `TestUndo_AnOwnDecision` |

## Planned

- A person chooses the mode of each of their applications, with a confirmation that it is them.
- With `none`, acts that ask today run without the question, within limits per day, listed and reversible.
- With `app`, the question is asked inside the application.

## Out of scope

- Closing or dismissing a finding through an AI without a request.
- Settings for a role, a team or a single agent.
- Deleting through an AI.
