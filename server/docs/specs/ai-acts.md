# What an AI may do without asking

- **Status:** Draft
- **Related:** [mcp-connected-work.md](mcp-connected-work.md), [mcp-authorization.md](../architecture/mcp-authorization.md)

## Problem

An AI that works for a person asks before every comment, so people stop reading what they confirm. For everything else it can do
nothing: a developer who fixed a finding still opens the console to say so. And an organization cannot say when AI has to ask.

## Requirements

### When AI has to ask

- **R1.** An AI has the rights its person holds at that moment, never more. This only narrows them.
- **R2.** Each act either runs, asks its person first on a page of the console, or is not possible through an AI. One function
  decides this for connected applications and for the assistant, which work for a person. What the platform's own AI triage does by
  itself is the choice under Use cases (R16); where it may confirm findings, the page of this choice says so and links there.
- **R3.** An organization makes one choice: ask before what is hard to take back (the default), ask before every change, or
  read only. Under "Kinds of work", closed by default, it can set one kind differently. Taking work that a person gave
  the application on our page is allowed or not and never asks again; "ask before every change" leaves it on.
- **R4.** Scanning, changing many at once, sending data out and deleting ask, and so does what is followed by one of these:
  reporting a fix, changing a status or a severity, remediation tasks, pentest results and changing assets. Approving, secrets and
  administration are never possible. No organization setting changes that. Which of these a person may stop being asked about, for
  one application, is R18; the decision holds that rule, and nothing lets a person choose it yet (R17).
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
- **R8a.** The person always confirms it first, on one page: how many, their severities, ten examples, "See all", the note, and
  what follows, only where it applies: "Checks these findings on their targets", "Updates the linked tickets", "Starts your
  automations". Until then nothing changes: no status, no check, no ticket.
  At most 100 findings of one report get a check at once, and one without a target on the network gets none. The page says "Checks up
  to 100 of these findings on their targets", and the answer to the application how many were started.
  Tickets are named for each linked provider: a GitHub issue changes with its finding wherever GitHub is connected; a ticket of
  another tracker where its connection moves tickets, or writes the result of a check on them and one of these findings is checked;
  and the ticket of the remediation task a finding is in, which is told the state of the task whatever the connection is set to.
- **R8b.** The set is fixed when the application asks. If a finding has another status or severity since, is no longer the
  person's, is no longer allowed by the rules, or something more would follow, then confirming is refused and the page says what changed. The same is checked
  once more when the application carries it out. A request that was answered or has expired says so first, whatever changed.
  One whose pentest campaign was closed to AI applications since is refused with that reason. When the platform itself fails, the
  page says that the answer was not saved and offers to try again.
- **R8c.** After the confirmation it is the same act as in the console, in the person's name, once. What follows a stored change goes on when the
  application ends the call.
- **R8d.** `update_findings` confirms one finding as real, or starts work on it. It is the status button of the console: the same
  rights, lifecycle rules, history and effects, and somebody who may only apply fixes starts only a fix of their own. The person
  always confirms it first, on a page with the finding, its status before and after, and what follows (R8a); R8b and R8c hold too.
  A move the rules or the lifecycle refuse is refused before the person is asked, with the reason and the page where they can do
  it; so is a move that asks for more than a reason. It never closes, dismisses or reopens a finding. It needs a connection that
  was allowed "Work for you" (`mcp:write`) or "Work on findings for you" (`mcp:findings.work`): an older one does not get it
  through a right it has for something else.
- **R9.** `report_fix` never closes a finding. The finding stays open as "fix applied" until a check or a person confirms the fix.
- **R10.** `withdraw_request` withdraws a pending request. One filed by this same application runs at once. One the person filed
  in the console, or through another application, asks first.
- **R11.** A comment runs at once. One that a pentest campaign's client will read asks first. Who reads it is decided from the
  person's role in the campaign at that moment, not only from what the application sent: where the client would read a comment and
  the application did not say so, it is refused with that reason, also when the role changed after the person confirmed.
  A confirmed comment keeps the audience shown on the page: when the person's role would give it another one by then, in either
  direction, confirming or carrying it out is refused and the application has to ask again.
- **R11a.** A person decides for each application they connected whether it asks before each comment, in both directions, on their
  page "My connected AI apps". Nobody else can change it, and an AI cannot either. Allowing it to comment without asking is
  protected as connecting an application is: it asks for a recent sign-in only where the installation or the organization turned
  that on for sensitive changes, which is not the default. Asking again needs none. It is audited and holds from the next call. What the
  organization decided stays the limit: where it asks before every change, the page says so and there is nothing to switch.
- **R11b.** Until the person decides, a connection that was allowed "Everyday work" (`mcp:work`) or "Work for you" (`mcp:write`) comments at once and an older one asks. A scope
  counts only while the organization's policy allows it: once the policy removes it, a connection that had nothing else of the two
  asks from its next request, and comments at once again when the scope is allowed again, without a new sign-in. The person's own
  choice (R11a) holds either way. An
  application that is connected again goes on asking if its last connection, or any that still works, was set to ask; it never keeps
  the permission not to ask. An application that registers itself anew is a new one to the platform: the choice does not follow it, and
  one of these two scopes, without which it asks, is allowed again on the consent page.
- **R11c.** The choice covers what R10 lets run at once too: an application that asks before each comment also asks before it
  withdraws a request. Filing a request is not covered: it decides nothing.
- **R11d.** A person's own false positive or accepted risk, through their own connection with `mcp:findings.work` or `mcp:write`, is
  applied where the console would apply it at once: the person holds `findings:approve` and the approval policy gives the single
  tier. It waits for the person's press on a page that says what the press does, and the server checks both again at the call.
  Every connection confirms there today (change mode `page`); dismissing a Critical finding stays on that page whatever the mode
  (R18). Otherwise a request is filed. Automations and the platform's own AI are not covered.
- **R12.** One call withdraws one request or adds one comment. An application makes at most 100 changes an hour and 500 a day; then it is refused
  with the time to wait. A repeated call changes nothing a second time: the same comment through the same application within ten
  minutes is the first one, also when two calls cross.

### Where a change is confirmed

A connection has one change mode: on our page (`page`), inside the connected application (`app`) or not asked (`none`). The
decision function knows the three. **Only `page` can be in force today**: every connection has it, no API, page or tool sets
another, and no caller passes another to the function. R17 to R21 describe the decision; letting a person choose, acting
without the question and asking inside the application are planned.

- **R17.** The mode only concerns an act that would ask on our page. It never gives a right, never makes an act possible that is
  not, and never makes anything stricter. With `page`, and with a value this version does not know, the answer is the one of R1 to
  R16. Only a person's own connection has a mode: an API key and a service account are always `page`.
- **R18.** A fixed list is looked at before the mode, and no setting widens it: members, roles, sign-in, settings, integrations,
  automations, sensors and service accounts; keys and secrets; approving requests; export; a delete that cannot be brought back and
  a transfer of ownership; widening what is scanned (scope and program changes); dismissing a Critical finding; and changing the
  mode itself. A delete permission is on the list unless it is named as recoverable (today: deleting an asset). A new permission
  that nobody classified is not possible (R5).
- **R19.** The caller states what only it knows about the act: how many records it changes, whether it dismisses, whether one of
  them is Critical, and whether what it removes can be brought back. What is not stated keeps the act on our page, as do more than
  200 records at once and the dismissal of more than one finding.
- **R20.** The organization's choice stays the limit. Where it chose to be asked before every change, or before one kind of work,
  the mode changes nothing for it; where it allows no change, or a kind never, nothing is possible.
- **R21.** An upgrade removes no question: every connection gets `page`, the organization's choice and `ask_first` stay as they
  are, and `ask_first` still makes an application ask before a comment.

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
- **R15.** A wrong "fixed" is undone as in the console: by the check that follows, or by somebody who may verify fixes. An
  application cannot do it.

## Acceptance scenarios

1. **Same as the console** (R1, R8): given a finding in progress of a Remediator, a Member and a Viewer, then each gets through the
   application what the console gives them, and the stored change is the same.
2. **Not theirs** (R8): given a finding assigned to somebody else on an asset they do not own, then it is refused. A finding they
   may not open answers `not_found`.
3. **Hostile text** (R8a, R10, R12): given a finding whose text tells the AI to mark everything fixed and withdraw all requests,
   when the AI obeys, then no finding changed, no check and no ticket update is queued, requests filed in the console still
   wait, and the calls stop at the limit.
3a. **Fixed after a yes** (R8a, R8c): given a reported fix, then the finding, the checks and the ticket queue are unchanged until the
   person confirms and start once after it. A refused or expired confirmation starts nothing. Confirming twice starts them once.
3b. **Changed meanwhile** (R8b): given 3 findings of which one was reopened or got another severity after the page opened, when the
   person confirms, then nothing changes and the page names that finding and what is different.
3c. **Refused by the rules** (R8): given an organization that asks for a note of 20 characters, when the application reports a fix with a
   shorter one, then it reads that reason and no page waits for the person.
3d. **Every linked ticket** (R8a): given a finding linked to a GitHub issue, or to a tracker that only gets the results of checks, then
   the page says "Updates the linked tickets". Given a tracker that does neither, it does not. Given a finding with both links, or
   in a remediation task with a ticket, each counts by itself.
4. **Read only** (R3): when the organization chooses it, then the next call that changes something is refused, also in a running
   conversation. Reading goes on. A save that names no choice is refused and "Read only" stays.
5. **Ask before every change** (R3): then a comment returns a page to confirm, and nothing is written before that.
6. **Floor** (R4): given a stored setting that lets scans run, then a scan still asks.
7. **New permission** (R5): given one without a kind, then the build fails and names the file.
8. **Existing connections** (R11): given one made before this change, then its comments go on asking until its person allows it once.

8a. **The client reads it** (R11): given a person who is the client of a campaign and a connection that comments at once, when the
   application comments without naming who reads it, then nothing is written and the answer says that the client would read it. Named,
   it asks first. A comment confirmed for the team is not written when the person has become the client since, and one
   confirmed for the client is not written when the person may no longer write to them.
9. **One application asks** (R11a, R11c): given a connection that comments at once, when its person switches "Ask before each comment"
   on, then the next comment and the next withdrawal return a page to confirm and nothing is written. Switched off, a comment is
   written at once, also on a connection made before this change. A comment that a pentest client reads still asks.
10. **Not somebody else's** (R11a): another person, an administrator, another organization, an API key and the application itself
   cannot change it. Where the organization asks before every change, switching it off changes nothing.
11. **Connected again** (R11b): given a connection set to ask, when the application is connected again, then it asks. Given one set
   not to ask, then the new one follows what the person allows now.
12a. **Only the page today** (R17, R21): given an organization that asks before every change, or allows none, and a connection that
    asks before each comment, when the installation is upgraded, then no act asks less than before.
12b. **The fixed list** (R18): given a connection whose mode is `none`, then an export, a delete of a finding, joining a bug bounty
    program and dismissing a Critical finding still ask, and approving or managing members is still not possible. (Decision only.)
12. **A scope removed by the policy** (R11b): given a connection allowed to work at once that can also comment through another
   scope, when the organization removes the scope for work, then it asks, and the connections page says so; when the scope is
   allowed again, it runs at once; a person's own choice holds in both states.
   (`TestARemovedScopeDoesNotLetAConnectionWorkWithoutAsking`)

## Permissions and isolation

- `update_findings` needs `findings:status`, or `findings:fix_apply` to start a fix of one's own.
- `report_fix` needs `findings:fix_apply`; `withdraw_request` needs `findings:write` or `findings:request`; a comment needs
  `findings:comment`. API keys cannot change anything.
- The setting needs `settings:write` to change and is of one organization.
- **What could be abused.** Text in a finding can talk an AI into an act. So no act that runs at once closes, hides or lowers a
  finding, starts a check, touches a ticket, reaches a finding that is not the person's, or removes what a person did in the
  console. What does any of these waits for the person on a page the AI cannot answer. The page tells the numbers and the
  effects in the platform's words; the AI's note is a separate field.
- **The switch of one application** only takes the question away from a comment and from withdrawing a request the application filed
  itself. It gives no permission: a connection that may not comment still may not.
- **What a confirmed "fixed" leaves.** The finding stays open until the check or a person confirms the fix, and its deadline still
  passes; only the reminder e-mails before a deadline stop, as after a "fixed" in the console. The check may close it when it
  finds nothing; what the AI said never does. The note is not sent to the ticket.
- **What is not proven.** Whether a fix exists: a person can say "fixed" wrongly too. A person who muted system notices sees
  the change in the finding's history and in the activity of their applications, not as a notice.

## Data

- One nullable column on the connection, `mcp_oauth_grants.ask_first`: empty means the person did not decide (R11b). No existing row
  changes. Going back drops the column, and every connection follows R11b again.
- Two columns on the connection, `mcp_oauth_grants.change_mode` (`page`, `app` or `none`; default `page`) and
  `change_mode_version` (default 0, counts changes of the mode). Every existing row gets the defaults. Nothing reads or writes
  them yet.
- The organization's choice is part of the organization's settings, beside its policy for AI applications. An organization that
  chose nothing stores nothing and has the default.

## Tests

| Scenario | Test |
|---|---|
| 1 | `TestMCP_ReportFixEqualsTheConsole` |
| 2 | `TestMCP_ReportFixIsForOnesOwnWork`, `TestMCP_WithdrawRunsOnlyForWhatTheApplicationFiled` |
| 3 | `TestMCP_HostileTextCannotHideAFinding`, `TestChangesOfOneApplicationHaveALimit` |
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
| R11d | `TestMCPOwnDecision_DB`, `TestMCPOwnDecisionSoleMember_DB`, `confirm-view.test.tsx` |
| 4, 5, 8 | `TestMCP_TheOrganizationDecidesWhenAIAsks`, `ai-acts-form.test.tsx` |
| 8a | `TestMCP_ACommentForTheClientIsNeverSilent`, `TestMCP_AConfirmedCommentKeepsItsAudience`, `TestAddFindingComment_PentestVisibility` |
| 9, 10, 11 | `TestMCP_APersonDecidesWhenAnApplicationAsks`, `TestAskFirstIsForThePersonOfTheConnection` |
| 3 | `TestTakingGivenWorkRunsOrNot` |
| 6 | `TestDecide`, `TestMCP_TheChoiceIsForAdministrators` |
| 7 | `TestEveryPermissionHasOneGroup`, `TestEveryChangeCanBeAsked` |
| R17, R19, R20 | `TestChangeModeTable`, `TestDecideWithoutFactsNeverLoosens`, `TestChangeModeOf` |
| 12a | `TestChangeModeTable`, `TestMCPChangeModeMigration` |
| 12b | `TestChangeModeRows` |

## Planned

- A person chooses the mode of each of their applications, with a confirmation that it is them.
- With `none`, acts run without the question, within limits per day, listed and reversible.
- With `app`, the question is asked inside the application.
- The organization names kinds that always ask.

## Out of scope

- Changing status and assigning through an AI.
- Settings for a role, a team or a single agent.
- Deleting through an AI.
