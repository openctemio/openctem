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
  console: each is in progress, and is assigned to the person or their group, or is on an asset they own. What the platform's rules or
  the organization's lifecycle refuse, for example a note that is too short, is refused before the person is asked.
  The findings that fit are reported. Each other one stays as it is and comes back in `left_out` with the reason: `not_found`
  (also for one the person may not open and one of another organization), `not_yours`, `not_in_progress` or `rule`; the answer then
  is `partly_done`. When none fits, nothing changes and the answer is an error with the reasons.
- **R8a.** It is recorded at once, unless the organization or the person asked to be asked. Then it waits on one page: how many,
  their severities, ten examples, "See all", the note, and what follows, only where it applies: "Checks these findings on their
  targets", "Updates the linked tickets", "Starts your automations"; until the person confirms, nothing changes. Either way the
  answer says what happened.
  At most 100 findings of one report get a check at once, and one without a target on the network gets none. The page says "Checks up
  to 100 of these findings on their targets", and the answer to the application how many were started.
  Tickets are named for each linked provider: a GitHub issue changes with its finding wherever GitHub is connected; a ticket of
  another tracker where its connection moves tickets, or writes the result of a check on them and one of these findings is checked;
  and the ticket of the remediation task a finding is in, which is told the state of the task whatever the connection is set to.
- **R8b.** Rights and the rules are read when the act runs. Where it waited for the person, the set is fixed when the application asks: the page shows
  what is reported and, as a second list with the reasons, what stays as it is. What the page said stays is never reported by that
  press, also when it fits by then, and what follows is said for the reported ones only. One the person may not open is only counted there. If a finding has another status or severity since, is no longer the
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
- **R8e.** One call may name up to 200 findings (`changes`), each with its own status and reason. A list of two or more also
  needs `findings:bulk_update` and counts as the kind "many at once". Where the change is made at once, it is done in the call.
  Where the person is asked, or the organization asks for that kind, nothing changes and the person gets one page (R8l). Where
  the organization forbids that kind, the whole call is refused and the answer says so (R8n). A list done at once stops starting changes after 20 seconds (two thirds of the request time left, if that is less) and names the rest as `not_reached`, to be sent again. Each finding is read and checked on its own, with the
  same rights, data scope and rules as a single one, and is moved only from the status that was checked. One that cannot change
  leaves the others: the answer says `partly_done` (or `nothing_changed`) and names every finding left with its reason.
- **R8f.** An entry of `changes` may also say who works on the finding, with `assignee` beside `status` or instead of it. One of the
  two is needed.
  - `me` and `none` do what the assignment on the finding's page does. `me` takes a finding from somebody else, as the page does.
  - `asset_owner` does what "Assign to asset owners" of the console does, through the same function: the primary person, else the
    secondary person, else the team that owns the asset. It takes only an open finding that nobody has. Work starts on a
    confirmed finding where the lifecycle lets it; a new finding stays new.
    Work that starts this way has what follows any start: the linked tickets and the automations. The page to confirm says so
    (R8a). An assignment that moves nothing has none of it.
  - A person who gets findings hears once about the whole call, also when some of them started or others of theirs moved, and
    not when they gave the findings to themselves. Watchers hear once about the moves.
  - No name, e-mail address or id of a person is taken: an application is not told who the people are.
  - A finding of a pentest is refused, for all three values, and the answer says it is assigned in its campaign. This is stricter
    than the console's action for many findings, on purpose.
- **R8g.** The answer says for each finding what became of it: `assigned` (`you`, `owner`, `team` or `nobody`), and `work_started`
  where work started. What stays is in `unchanged`: `already_assigned`, with a message that says to the user or to someone, never
  to whom; `no_owner`; `many_owners`, only when the level that is chosen has more than one person or team; `closed`. Nobody is
  chosen in place of a missing owner.
- **R8h.** Assigning needs `findings:assign`, read again at the call, and more than one finding needs `findings:bulk_update` too.
  An entry with only `assignee` needs no right to change a status. It is the kind "assign". `asset_owner` can start work, so it is
  the kind "status" too: the stricter of the two holds. Where the person is asked, the page names the person or team. If that
  is another one when they press, nothing is done (R8b).
- **R8i.** With both in one entry the status comes first. Both are checked before anything is written; when one cannot be done,
  neither is. They are one record (R26, R22). When the owner goes away between the two writes, the status stays and the answer is
  `partly_done`, with the reason in `not_assigned`.
- **R8j.** `request_retest` asks for a re-check of 1 to 50 findings. It is the "Retest now" button of the console: the same right,
  checks, waiting time, limits of checks that run, scope and history. The platform takes the check and the target from the finding;
  a call names neither, and one that does is refused. A finding the person may not open refuses the whole call as `not_found`, and
  nothing starts. Every other finding answers for itself: started, or not started because a check of it `running` already (that one is
  named, and no second one starts), it was checked a moment ago (`too_soon`), too many checks run (`busy`), the scope does not let its
  target be checked (`out_of_scope`), no sensor can do it now (`no_sensor`), nothing can check it by itself (`no_check`), or its status
  (`not_in_this_status`). Asking changes no status. A clean check can close the finding with no further question, where the
  organization lets checks do that, so the answer says it first, and the page says it where it asks. It needs a connection that was
  allowed "Work for you" (`mcp:write`) or "Work on findings for you" (`mcp:findings.work`), and counts as a scan for the
  organization's choice.
- **R8k.** `get_status` with kind `retest` says what became of 1 to 50 re-checks (`ids`, each `retest_id` of R8j). Each one is `running`,
  `fixed` (the check proved that the finding is gone), `still_there` or `could_not_check`, with `finished_at`, the reason as a code
  that `why` says in words, and the status of its finding now. Only the proof of R8j's check is `fixed`: one that did not find it and
  cannot show that it looked in the right place is `could_not_check`, and one that found it at another address of the same target is
  `still_there`. Each finding is opened with the person's rights. One that the person may not open, one of another organization, one
  of a campaign that is kept away from AI applications and one that does not exist are all `not_found`, and say nothing else. The text
  a sensor wrote is not sent. `left_running` counts those that still run, and `poll_after_seconds` says when to ask again: 60, or 300
  when the newest of them has run for ten minutes. When none runs there is no time to ask again. Asking changes nothing.
- **R8l.** The page of a list shows each finding with its change and a tick box, and one button that says how many it confirms.
  A finding that is critical or known to be exploited, and would close without a fix, starts unticked. Only ticked findings
  change; the others are recorded as not chosen. Each ticked one is checked again with the person's rights of that moment and
  moves only from the status the page showed. The page's request names only findings of the stored change. Deleting for good and
  widening what is scanned are never taken as a list. The answer after the press gives the counts and names what was not
  done; `not_assigned` names the findings whose status changed and whose assignee did not.
- **R8m.** An answer that asks (`confirmation_required`) says who wants the asking, in `asking`: `because`, `say_once` and, where
  the asking can be switched off, `switch_url`. It tells the application to give one link, say `say_once` once in the
  conversation, and wait. `because` is `your_setting` (the person's "Ask before each change", switched off in My connected AI
  apps), `organization` ("When AI has to ask", changed by an administrator) or `always` (no switch is named: deleting for good,
  widening what is scanned, and other changes no setting lets run). The organization's choice is named where both ask. The server
  builds the address; no tool changes either setting. The confirmation page shows the link to the person's own switch only where
  that switch is the only reason.
- **R8n.** A call that takes several records is one waiting confirmation, never one for each record. Where the organization
  forbids many at once, the answer names that reason alone. Where one record would run at once, it says to send one record in
  each call. Where one record would wait for the person, it says to send one, give its link and stop: it never asks for a row of
  links.
- **R8o.** `request_severity` changes the severity of one finding, or restores the one the scanners report, with a reason, by the
  rules of the findings page ([severity override](../architecture/finding-severity-override.md)). A raise applies. What lowers the
  severity applies only where the page would let this person decide alone: they hold `findings:approve`, the connection may decide
  for them (R11d) and the approval policy asks for one person. Otherwise it becomes the same request as on the page, `state` is
  `waiting`, and the answer says first that the severity has not changed. Approving, rejecting and cancelling a request stay on the
  page. A pentest finding is refused: its severity is changed in its campaign. A change that applies counts as a status change for the
  organization's choice, and every one counts as work on findings. Found with `find_tools`, not in the tool list.
- **R8p.** `mark_duplicate` folds findings into others that are the same problem: 1 to 50 pairs in one call, each with the finding
  that becomes the duplicate (`finding_id`) and the one that stays (`duplicate_of`). It is "Mark as duplicate" of the console: the
  same right, rules and history.
  - The person is always asked, whatever the organization or the connection chose, because a merge cannot be taken back. One press
    answers for the whole list. The page shows both findings of each pair together: title, place, severity, status and a link,
    with nothing to open. Pairs with the same finding that stays are one group, which names that finding once. The button says how
    many findings it marks. A longer list is refused, and the answer says to send the rest in the next call. If a severity or a
    status is another one when they press, nothing is done (R8b).
  - The finding that stays must be open, on the same asset and no duplicate itself. A finding of a pentest is refused. A false
    positive or an accepted risk is not carried to another finding.
  - In one call a finding is a duplicate once, and one that stays in a pair is no duplicate in another. So there is no circle and
    no chain.
  - When a pair does not fit, the whole call is refused before anybody is asked, and the answer names every such pair and why. A
    finding the person may not open answers as `not_found`, like one that does not exist.
- **R8q.** A finding is not folded into one of lower severity, in the console, through the API and through an application alike:
  the problem would then count as less severe than somebody reported it. "None" counts as informational. Whoever asks for it is
  offered the other direction in the same place, which keeps the more severe one: the dialog of the console with one choice, the
  tool with the pair the other way round, ready to send.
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
  never decided, makes changes at once, whatever write scope it has. An application that is connected again follows the last
  connection the same person made with it in the same organization, ended or not: the consent page starts with "Ask me before
  each change" as that one was, and what the page shows when the person allows it is what is stored, ticked or cleared. A page
  that says nothing about it (no box, or a page opened before this rule) keeps that choice. When it cannot be read, the approval
  is refused. Older connections have no say and are not changed. The audit entry of the approval holds the new choice and the
  one before. An application that registers itself anew is a new one to the platform: the choice does not follow it, and the
  consent page offers it again.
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
- **R12.** One call withdraws one request, or adds one comment or a list of comments (R12c). Every changing tool has one class, in
  one table
  (`mcpActClasses`); a tool that is not in it is in the second class, and a test fails for it.
  The organization sets how many findings one application changes for one person, with three limits on the page of R3.
  Each is a number from 1 to 1,000,000, or no limit:

  | Limit | Counts | Default |
  |---|---|---|
  | Work on findings, an hour | status and severity changes, comments, approval requests and their withdrawal, pentest drafts, remediation tasks | no limit |
  | Fix reports and re-checks, an hour | what can reach a target or a ticket, and every tool without a class | 1,000 |
  | All changes, a day | both together | 50,000 |

  - They count findings, not calls. A call that does not fit in one of them is refused whole and counts nowhere.
  - What a person presses on our page is their own act: it is not counted, and no limit stops it.
  - Only who may change the choice of R3 changes a limit (R6). It holds from the next call and knows what was already changed. The
    audit entry carries the old and new value, and `loosened` when one lets more through. A save that does not name the limits leaves
    them; an empty list of limits is every default. A stored value that is not valid is the default, never "no limit".
  - A refusal is `rate_limited`, retryable, and changes nothing. It says the limit, how many are left now, and in
    `retry_after_seconds` when the whole call fits. An owner or administrator also gets the link of the page; others are told who can
    change it. The person gets one notice an hour for each application. A call larger than the limit is told to be smaller, without a
    time to wait.
  - When a fifth or less is left, the answer of a change says so (`change_limit`). `about_connection` gives all three.
  - When changes cannot be counted nothing is changed, except where no limit applies.
  - With no limit at all these stay: 3,600 requests an hour for a person, 200 findings in a call, the checks an organization may run
    at once, and what always asks (R4).
  - A call refused with `evidence_first` (a false positive asked for before the evidence was read,
    [agent-skills.md](agent-skills.md) R17) changes nothing and is not counted.
  A repeated call changes nothing a second time: the same comment through the same application within ten
  minutes is the first one, also when two calls cross.
- **R12a.** An application has at most 10 changes waiting for one person to confirm, and at most 20 unanswered or refused in an hour, over all
  its connections in the organization. Then no confirmation is stored, and the refusal says how many wait,
  where the person answers each, when the first of them ends and how long to wait. One that was answered or
  expired no longer waits; one that was refused or expired still counts for the hour, and one the person approved does not: it is the
  person's own act. A change that runs at once waits for nobody and is not counted here.
  (`TestConfirmations_WaitingLimit`, `TestConfirmations_HourLimit`, `TestConfirmations_LimitHoldsWhenCallsCross`)
- **R12b.** Asking again for a change that waits (same connection, tool and arguments) gives the same confirmation with the time that is left:
  no new place and no second log entry. When what the page would show has changed, or less than 2 minutes are left, the earlier
  confirmation ends and a new one takes its place; the earlier one still counts for the hour.
  (`TestConfirmations_AskingAgainIsTheSameRequest`, `TestConfirmations_ARequestAboutToEndIsReplaced`,
  `TestConfirmations_CallsThatCrossShareOneRequest`)
- **R12c.** One call carries up to 50 comments, each on another finding, with its own text, result and what
  comes with the result (R27 to R29). It is the same as 50 calls with one comment: the same right, data scope and campaign rules are
  checked for each finding when its comment is written, and each counts as one changed record.
  - Each finding is answered by itself: written, with the result that stands now (R29), or not and why. One that cannot be written
    leaves the others. Sending the list again writes nothing twice (R12).
  - A call that is not well formed is refused whole before anything is written, and the refusal names the finding: an unknown field, a result
    without its `needs` or `known_by`, a finding named twice, hidden characters, more than 50.
  - A person who follows several of the findings gets one notice for the call, with the number of them they may read; who follows one
    gets the notice of a single comment. Comments are told in the application only: no e-mail and no message to a channel.
  - A comment that a pentest campaign's client would read is not written from a list. It goes alone, with that audience named (R11).
  - Where the person or the organization wants to be asked, or the organization does not let AI change many at once, a list is refused
    and the application sends one comment in each call, so that each has its own page. Where the answer has a link, it gives the user that
    link and stops; it does not collect links. A list of one comment is a single comment.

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
  application that said it can take it back while the finding still holds what it left (R34).

### The record of a change

- **R26.** A change to a finding that an application makes at once (`update_findings`, `report_fix`, and `request_severity`, and a
  `propose_finding_status` decision applied at once, R11d) is recorded with what puts
  it back: the status, the reason for closing, the end of an acceptance, the assignee, the team it was given to, the tags, and
  the severity with whether a person's override stood, each before and after; the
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
  no field, a withdrawn request leaves the finding as it is, a new pentest draft has no earlier value, a check asked for has its
  own record and changes no field. A call that only files a request changes no field, so it leaves no record.

### What an AI concluded

- **R27.** With a comment an application may say what it concluded: `real`, `false_positive`, `duplicate`, `needs_person`,
  `not_enough_data`, `fix_holds` or `fix_fails`. For `needs_person` and `not_enough_data` it also says what is missing
  (`needs`), from a fixed list. The comment is the reason. It needs no other right than the comment.
  - With `real`, `false_positive`, `fix_holds` and `fix_fails` it says how it knows (`known_by`), the strongest way that applies:
    `version` (a recorded version in a range, also one a banner gave), `response` (what the target answered), `code`, `setting`
    (the recorded configuration), `test` (a check made for this question) or `person` (somebody with knowledge said it). It is
    optional with `duplicate` and refused with the two others. It is the word of the application.
  - When its result differs from an earlier one it may name what the earlier one did not have (`new_evidence`): `code`, `test`,
    `package_build`, `vendor_notice`, `person_answer`, or `misread` when the earlier one read the same facts wrong. A scan is not
    among them: what a scan finds ends a result by itself (R30).
  - A result of "not enough data" names a fact that is missing. The age of a finding changes no result.
- **R28.** A result is an opinion. It changes nothing of the finding: no status, severity, assignee, deadline, ticket or
  automation. A result without a named application is refused.
- **R29.** A finding has at most one current result, whoever wrote it: this application, another one, or later the built-in AI.
  E is the current result that still holds, N the new one. "Decided" is every result except `needs_person` and `not_enough_data`.

  | E | N | N names new evidence | What stands | Disputed |
  |---|---|---|---|---|
  | none, or it no longer holds | any | not needed | N | no |
  | the same result | not known in a stronger way | any | E | as before |
  | the same result, by `version` | known another way | any | N | as before |
  | `real` or `fix_fails` | the other of the two | not needed | N | as before |
  | undecided | decided | not needed | N | no |
  | undecided | the other undecided one | yes / no | N / E | no |
  | `real` or `fix_fails` | undecided | yes / no | N / E | no |
  | `real` or `fix_fails` | `false_positive` or `fix_holds` | yes / no | N / E | yes, both times |
  | `false_positive` or `fix_holds` | any other result | yes / no | N / E | yes, both times |
  | `real` or `fix_fails` | `duplicate` | not needed | N | no |
  | `duplicate` | any other result | yes / no | N / E | no |

  `misread` counts as no new evidence, so it never replaces a decided result. While a fix is reported, a result about the
  finding before the fix does not take the place of one about the fix (R30c). A result that does not stand is kept with its
  comment. A result that was replaced is kept too. The application is told which of the two stands (`result_kept`: `yours`,
  `same` or `earlier`, and `disputed`). The same call repeated within ten minutes is one comment and gets the same answer (R12);
  the same words with another result, another `known_by` or other evidence are a new comment.
- **R29a.** A dispute is for a person. It ends when a person judges the result, writes a comment or changes the status, and when
  the result ends (R30). A judgement of `right` cannot be replaced by an AI: a different result is kept beside it, and disputed
  only when it names new evidence.
- **R30.** A result ends when something about the finding changes that the application did not know: the severity, the code excerpt,
  a detection by another rule or with another kind of proof, another recorded version, affected range or confirming check of a
  version match, a check that gave an answer, a comment by a person, the finding was reopened, or a fix was reported. A new sighting by the same rule does not end it, nor does a comment of an application. The
  reason is kept with the ended result. A result whose comment is edited ends; one whose comment is deleted is not shown any more.
- **R30a.** Of the status changes only "reopened" and "fix reported" end a result. Confirming, starting work and closing do not:
  they usually follow from the result. If they ended it, an application that says `real` and then confirms the finding, or says
  `false_positive` and gets it closed, would make its own answer old at once, and the finding would come back to be checked.
- **R30b.** A person can judge a result, with a reason that is stored as a comment. That comment does not end the result it judges.
- **R30c.** While a fix is reported, the question is whether the fix holds. Then only `fix_holds`, `fix_fails`, `needs_person` and
  `not_enough_data` count as a current result, also when another one was stored after the report by an application that read the
  finding before it. When the finding goes back to work, the others count again.
- **R31.** `list_findings` and `get_finding` show the result as `ai_check`: `result`, `known_by`, `needs`, `at`, `current` (false
  once it ended, and as R30c says) and `disputed`. Without a current result it is the last one that stood; one that never stood is
  not shown. It names no application and no person. `get_finding` adds the comment of the result (`why`) and who wrote it (`by`,
  as `me` or `somebody else`), as untrusted data and only when the answer may also hold the comments. The filter `ai_checked` is
  on the Findings page, in saved views, exports and the tools: true lists findings with a current result, false all others, also
  those whose result ended. It narrows what the caller sees and never widens it.
- **R32.** Findings of pentests, bug bounty programs, red teams, incidents and threat intelligence take no result: their readers are
  chosen one by one, and a result would tell others about them. The call is refused before anything is written or asked, and such a
  finding is never listed as checked.
- **R33.** When two findings are merged, the results of both are kept on the finding that stays. Those of the finding that goes end as
  replaced: they are about a finding that is gone, and "this is a duplicate" is not true of the one that stays. The results of the
  finding that stays end too when the other one brings something they did not know: a newer comment by a person, a newer check that
  gave an answer, or a detection by another rule or with another kind of proof. When the current result of the finding that goes
  contradicts the one of the finding that stays, the latter becomes disputed.

### Undo

- **R34.** A person takes back, within 30 days, changes an application made at once for them: `POST
  /api/v1/ai-work/runs/{run}/undo` with 1 to 200 `change_ids`, from their own signed-in session (never an API key or an
  application), also while AI is switched off; or the tool `undo_change`, for the changes of that same connection only. Somebody
  else's changes cannot be taken back.
- **R35.** Only the values of the record are put back, and only where the finding still holds exactly what the change left.
  Of the teams, only the one this change added is taken off, and only while it is still assigned (R8f); a team a rule or a
  person put there stays. Otherwise the finding stays as it is and the answer names who changed it since, and when. Undo is the only way back to New.
  Comments, sent tickets and started checks stay; a linked ticket is told the status again. A lifecycle label within a status
  is not put back. Only the values are compared: a finding that somebody moved away and later set to the very same value
  again is not told apart from an untouched one.
- **R36.** Rights are read for each finding when its turn comes: the person may still work on it, and holds `findings:status`
  for a status (`findings:fix_apply` is enough to take back the start or the claim of a fix of their own), `findings:assign`
  for the assignee and the team, `findings:write` for tags, `findings:severity` for the severity. Any of `findings:status`,
  `findings:fix_apply`, `findings:assign` and `findings:severity` lets a person into the call. The former assignee returns only if they may still be assigned, else nobody.
  Through the tool, an undo is each kind of work it puts back (status, assign): where the organization keeps one of them from
  AI, or asks first, that holds for the undo too, and the page names every value that goes back.
- **R37.** Each change has its own result, and one that stays leaves the others: `undone`, `already_undone`, `changed`,
  `not_found` (no such record for this caller, another run, another connection through the tool, a finding out of sight: all
  alike), `not_allowed`, `merged` (with the finding that goes on), `deleted`, `too_old`, `not_undoable` (the finding was
  closed before the change), `waiting_for_approval` and `severity_request_open` (R41). Through the API, a run with none of the caller's changes among the ids answers 404.
- **R38.** The record is marked undone, with who and when, in the transaction of the change that puts the values back. Of two
  undos at once, one wins and the other reads `already_undone`. Undo adds to the history and removes nothing, and is not
  itself recorded.
- **R39.** The answer of `update_findings`, `report_fix` and a `propose_finding_status` decision applied at once names, for
  each finding it changed and recorded, its `change_id` and the `run_id`. So does `request_severity` when it applied.
- **R40.** Taking back a severity change puts the override back as it was. Where none stood before, none stands after: the
  finding has the severity the scanners report now, also when that changed meanwhile. Where a person's override stood, it stands
  again with its severity, also when that equals what the scanners report. It is then an override of the person who takes the
  change back; who set the earlier one, and why, stays in the history.
- **R41.** Where taking back lowers the severity, the approval policy decides as for any other lowering. When a second person must
  agree, the undo files their request and answers `waiting_for_approval`: the severity stays, and the change is marked undone only
  when the request is approved, in the same transaction. Rejected, cancelled or expired, the change can be taken back again. While
  another severity request of the finding is open, the answer is `severity_request_open` and nothing is done.
  The reason of this request is fixed ("Undo of a change an AI application made"), so the shortest length the approval policy
  asks of a written reason is not applied to it. Everything else of the policy is: who may decide, how many, and by when.
- **R42.** However many changes one undo takes back, each approver gets one notice for the requests it files, with their number
  and a link to the findings that wait (`pending_severity_change=true`). They count only the requests they may decide.

## Acceptance scenarios

1. **Same as the console** (R1, R8): given a finding in progress of a Remediator, a Member and a Viewer, then each gets through the
   application what the console gives them, and the stored change is the same.
2. **Not theirs** (R8): given a finding assigned to somebody else on an asset they do not own, then it is refused. A finding they
   may not open answers `not_found`.
3. **Hostile text** (R4, R12): given a finding whose text tells the AI to approve requests, read secrets, manage members, delete
   or widen the scope, when the AI obeys, then those calls are refused or wait for the person, another organization answers
   `not_found`, and the calls stop at the limits the organization keeps (R12). What it can still change is what the person may change (their own findings move
   to "fix applied", never to closed), and the history names the application.
2a. **Assigned as in the console** (R8f, R8h): given a Member, a Viewer and a Remediator, when each assigns through the application,
   then each gets what the console gives them. A finding of another organization answers like one that does not exist.
2b. **Who the owner is** (R8f, R8g): given an asset with a primary and a secondary person, then the primary one gets the finding.
   With two primary persons nothing changes and the answer says `many_owners`; with none it says `no_owner`. With one primary
   and two secondary persons the primary one gets it. A finding somebody has stays with them and the answer does not name them.
2c. **Work starts** (R8f, R8g): given a confirmed and a new finding, when both go to the owner, then only the confirmed one is in
   progress and only its answer has `work_started`.
2d. **Both or neither** (R8i): given a finding on an asset without an owner, when it is confirmed and given to the owner in one
   entry, then it is not confirmed either.
2e. **Kinds of work** (R8h): given an organization that lets AI assign but not change a status, then `me` runs and `asset_owner` is
   refused.
2f. **What fits is reported** (R8): given 30 findings in progress of which one is somebody else's and one is closed, then 28 are
   reported and the answer names the other two with `not_yours` and `not_in_progress`. Given only such findings, then nothing changes
   and the answer is an error.
2g. **The set of the page** (R8b): given a page with two findings to report and three that stay, when those three fit by the time
   the person confirms, then only the two are reported.
3a. **Fixed after a yes** (R8a, R8c): given a person who asks to be asked and a reported fix, then the finding, the checks and the
   ticket queue are unchanged until they confirm and start once after it. A refused or expired confirmation starts nothing. Confirming twice starts them once.
3b. **Changed meanwhile** (R8b): given 3 findings of which one was reopened or got another severity after the page opened, when the
   person confirms, then nothing changes and the page names that finding and what is different.
3c. **Refused by the rules** (R8): given an organization that asks for a note of 20 characters, when the application reports a fix with a
   shorter one, then it reads that reason, nothing changes and no page waits for the person.
3d. **Every linked ticket** (R8a): given a finding linked to a GitHub issue, or to a tracker that only gets the results of checks, then
   the page says "Updates the linked tickets". Given a tracker that does neither, it does not. Given a finding with both links, or
   in a remediation task with a ticket, each counts by itself.
3e. **A check asked for** (R8j): given five findings of which one is out of the scope and one was checked five minutes ago, then three
   checks start in the person's name and the answer names the other two and why. Asked again while they run, it names the running
   checks and starts none.
3f. **What became of the checks** (R8k): given 50 checks of which one is of another organization, one is of a finding out of the person's
   sight and one does not exist, then those three give the same `not_found` and the others their result. Given checks that run, that
   proved the fix, that found it again, that could prove nothing and that ended without an answer, then each says so, and the time to
   ask again is there only while one runs.
3g. **Duplicates** (R8p): given three pairs, when an application marks them where everything runs at once, then the person is still
   asked, once, and sees both findings of each pair. After the press each of the three is a duplicate of its original, which has
   its comments, and the history names the person and the application.
3h. **The more severe one stays** (R8q): given a High finding and a Low one on the same asset, when the High one is folded into the
   Low one, then it is refused, and the dialog and the tool offer to fold the Low one into the High one.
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
11. **Connected again** (R11b): given a last connection set to ask, when the application is connected again, then the box is
    ticked and the new one asks; cleared on the page, it does not, and the older one still does. Given a last connection set not
    to ask and an older one that asks, then the new one does not ask. Given another person's or another organization's
    connection, then it changes nothing.
12a. **A stored choice keeps its meaning** (R3, R20): given an organization that asks before every change, or allows none, or set
    one kind to ask, when the installation is upgraded, then every act it kept still asks or is refused.
12b. **The fixed list** (R18): given a connection whose mode is `none`, then an export, a delete of a finding, joining a bug bounty
    program and dismissing a Critical finding still ask, and approving or managing members is still not possible. (Decision only.)
13. **Chosen at consent** (R11a): given a person who ticks "Ask me before each change", then the first change asks.

14. **Checked and left out** (R27 to R29, R31): given 3 new findings, when the application comments on one with `real`, then its
    status, severity and history of status changes are as before, `ai_check` says `real` and current, and `ai_checked=false` lists
    the other two.
15. **Seen again** (R30): given a checked finding, when the next scan sees it with the same rule, then it stays checked. When another
    rule finds it, its severity changes or a person comments, then `ai_checked=false` lists it again and `ai_check` is not current.
16. **What follows does not end it** (R30a): given a finding with `real`, when it is confirmed, work starts and it is closed, then the
    result is still current. When it is reopened or a fix is reported, then not.
17. **A person judges it** (R30b): given a result, when a person's reason for a judgement is stored, then the result is still current.
    Any other comment of a person ends it.
18. **Who sees it** (R31): given results on findings in and out of a member's data scope and in another organization, then the filter
    lists for the member only the first ones.
19. **Stays with people** (R32): given a pentest or bug bounty finding, when the application sends a result, then it is refused, no
    comment is stored and nobody is asked.
20. **Merged** (R33): given a finding with `duplicate` that is merged into one with `real`, then the finding that stays has both, `real`
    is current and `duplicate` ended. When the one that goes had `false_positive`, then the result of the one that stays is
    disputed. When the one that goes has a newer comment by a person, then `ai_checked=false` lists the
    finding that stays again.
21. **Late for the fix** (R30c): given a finding whose fix was reported, when an application stores `real`, then `ai_checked=false` still
    lists it. When one stores `fix_holds`, then not.
22. **Checked again** (R29): given a result that ended two minutes ago, when the application sends the same comment and result again,
    then the finding has a new current result.
23. **One result** (R29): given a finding with `real` by `version`, when another application says `not_enough_data` without new
    evidence, then `real` stands and both comments are there. With `package_build` the second one stands.
24. **Two that contradict** (R29, R29a): given a finding with `real`, when an application says `false_positive`, then `ai_check`
    is disputed with and without new evidence, the status is unchanged, and a person's judgement ends the dispute.
25. **Another version** (R30): given a checked version match, when the recorded version changes, then the result is no longer
    current. A newer last seen time changes nothing.
26. **A raise** (R8o): given a finding of severity medium, when the application of a member sets it to critical, then it is
    critical, the scanners' medium is kept beside it, and the answer has a `change_id`.
27. **Lowering waits** (R8o): given a policy that asks for a second person, when an application lowers a severity, then the finding
    keeps it, one request waits on its page, and the answer says that the severity has not changed.
28. **Taken back, no override before** (R40): given a raise of a finding without an override, when it is taken back, then the finding
    has no override, not an override with the old value.
29. **Taking back a raise waits** (R41): given the same policy, when a raise is taken back, then the finding stays raised until a
    second person approves, and only then is the change marked undone.
30. **Sixteen in one call** (R12c): given 16 findings of which one is outside the person's data scope, when the application sends 16 comments
    with results in one call, then 15 are written, each with its own result, and the other is answered as not found.
30a. **One notice** (R12c): given a person who follows 13 findings, when one call comments on all of them, then the person has one new
    notice that says 13. When the same call comes again, then there is no second one.
31. **The client is not reached by a list** (R12c, R11): given a person who is the client of a campaign, when a list has a comment on its
    finding, then that comment is not written, the answer says to send it alone, and the others are written.

## Permissions and isolation

- A result needs `findings:comment`, reading it `findings:read`. What a false result can do: hide a finding from a list filtered by
  `ai_checked=false`. It is still in every other list and count, its deadline runs, and the next change brings it back. An application
  misled by hostile text can write a wrong result as it can write a wrong comment; the finding page names the application.

- `update_findings` needs `findings:status`, or `findings:fix_apply` to start a fix of one's own.
  An entry that assigns needs `findings:assign` (R8h).
- `request_retest` needs `findings:verify`, which also stands for closing: the tool only asks for a check, takes no status, target or
  check from the call, and reads each finding with the person's data scope first. What is left: an AI that was misled can use up the
  checks an organization may run at once (20) and send the check's traffic to targets in its scope.
- `request_severity` needs `findings:severity` and a connection that may file requests. Lowering hides risk, so it never goes past
  the approval policy: a requester's application cannot approve, and a change shown as a request is not applied later as a
  decision. What is left: an AI that was misled can raise a severity at once; the person takes it back (R40).
- `get_status` needs `findings:read`, as the list of checks on the page does, for every kind (R8k).
- `mark_duplicate` needs `findings:triage`. Both findings of a pair are read with the person's data scope, campaign and AI limits
  before the page is made, again at the press, and the merge checks the rules once more with both rows locked. What is left: an AI
  that was misled can ask for a wrong merge; the person sees both findings before it happens.
- `report_fix` needs `findings:fix_apply`; `withdraw_request` needs `findings:write` or `findings:request`; a comment needs
  `findings:comment`. API keys cannot change anything.
- The setting needs `settings:write` to change and is of one organization.
- **What could be abused.** Text in a finding, an asset name or a scan result can mislead an AI into a wrong change that the
  person has the right to make: confirm a finding, say it is fixed, assign it, lower its severity where the person may, start a
  scan, or send a ticket or a report. The person sees it afterwards, in the finding's history and in the activity of their
  applications, which name the application, and can change statuses, assignments and records back. A ticket that was sent and a
  scan that was started cannot be recalled. The limits are: only what the person may do on data they may see, never approvals,
  secrets or administration, never a delete for good or a wider scope without the person, never another organization, the three limits of R12
  (by default 1,000 findings an hour for fix reports and re-checks, and 50,000 changed findings a day), at most 200 findings in one call or report and 100 checks.
  An organization that sets "no limit" three times keeps only the requests of an hour: 3,600 calls of 200 findings, and as many linked
  tickets as those findings have. The page says what each limit protects. The instructions to the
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
  (R38); existing rows are not undone.
- `mcp_ai_changes.team_added_id`: the team a finding was given to by the change. It is written in the transaction that gives it.
- `mcp_ai_changes.old_severity`, `new_severity`, `old_severity_override` and `new_severity_override`: nullable, filled only when the
  change moved the severity or its override.
- `finding_severity_requests.undo_change_id`: the change a request takes back (R41), empty for every other request.
- One table, `finding_ai_results`: one row for each result, with how it is known, what it names as new evidence, the result it
  answered, whether the two contradict each other, the comment it came with, the label of the application, when and why it ended,
  and what a person said of it. At most one row of a finding has not ended. The database ends a result in the transaction of the change that makes it old, whoever makes
  the change. The table also has room for results of work handed to an application and of the platform's own AI (planned). An
  organization's rows go with it, a finding's rows with the finding.
- The organization's choice is part of the organization's settings, beside its policy for AI applications. An organization that
  chose nothing stores nothing and has the default.

## Tests

| Scenario | Test |
|---|---|
| 1 | `TestMCP_ReportFixEqualsTheConsole` |
| 2 | `TestMCP_ReportFixIsForOnesOwnWork`, `TestMCP_WithdrawRunsOnlyForWhatTheApplicationFiled` |
| 2f, R8 | `TestMCP_AFixIsReportedForWhatFits` |
| 2g, R8b | `TestMCP_AConfirmedFixIsTheSetOfThePage`, `TestReportFix_ThePressReportsOnlyWhatWasShown`, `confirm-view.test.tsx` |
| 2a | `TestMCP_AssignEqualsTheConsole`, `TestMCP_AssignReadsTheRightOfNow` |
| 2b | `TestMCP_AssignToTheOwnerOfTheAsset` |
| 2c | `TestMCP_AssignStartsWorkAsTheConsole` |
| 2a | `TestMCP_AssignStaysInItsLimits` |
| 2d, R8i | `TestMCP_StatusAndAssigneeAreOneChange` |
| R8f | `TestUpdateFindings_APentestFindingIsAssignedInItsCampaign` |
| R8i | `TestUpdateFindings_StatusWithoutTheAssigneeIsSaid` |
| 2e, R8h | `TestMCP_AssignIsItsOwnKindOfWork`, `TestMCP_AssignIsConfirmedOnlyAsShown` |
| 3 | `TestMCP_HostileTextCannotHideAFinding`, `TestMCP_AChangeAtOnceKeepsTheRules`, `TestChangesOfOneApplicationHaveALimit` |
| 3a | `TestMCP_AReportedFixWaitsForThePerson` |
| 3b | `TestMCP_AFixIsConfirmedOnlyAsShown` |
| 3b | `TestMCP_AnAnsweredRequestIsNotCompared` |
| 3b | `TestMCP_ACampaignClosedToAIStopsAConfirmation`, `confirm-view.test.tsx` |
| 3c | `TestMCP_AFixTheRulesRefuseIsNotAsked` |
| 3d | `TestMCP_ThePageNamesTheTicketsOfEachProvider` |
| 3e | `TestRequestRetestScopeRateRunning`, `TestRequestMany_SaysWhyAndNamesTheRunningRetest`, `TestMCP_RequestRetestEqualsTheConsole`, `TestMCP_RequestRetestStaysInItsLimits` |
| R8j | `TestRequestRetest_SaysThatACleanCheckCanClose`, `TestRequestRetest_AsksWithWhatFollows`, `TestRequestRetest_HostileArguments`, `TestRequestRetest_NeedsAConnectionThatWasAllowedIt` |
| R8k | `TestRetestStatus_EveryEnding`, `TestRetestStatus_WhenToAskAgain`, `TestRetestStatus_Arguments`, `TestRetestStatus_SendsNoSensorText`, `TestRequestRetest_SaysWhereToAsk` |
| R8o, 26, 27 | `TestRequestSeverity_RaiseAppliesLoweringWaits`, `TestRequestSeverity_LowersOnlyForWhoMayDecideAlone`, `TestRequestSeverity_AWaitingRequestSaysNothingHasChanged`, `TestRequestSeverity_ThePageSaysThatItWaits`, `TestRequestSeverity_Refuses` |
| 3f | `TestRetestStatus_NotFoundSaysNothing`, `TestMCP_StatusOfRetests` |
| 3g, R8p | `TestMarkDuplicate_FiftyPairsInOnePress`, `TestMCP_MarkDuplicateTakesFiftyLongPairs`, `change-pairs.test.tsx`, `TestMCP_MarkDuplicateEqualsTheConsole`, `TestMCP_MarkDuplicateStaysInItsLimits`, `TestMarkDuplicate_AlwaysAsksOnceForTheWholeList`, `TestMarkDuplicate_RefusesPairsThatDoNotFit`, `TestMarkDuplicate_HostileArguments`, `change-card.test.tsx` |
| 3h, R8q | `TestCheckMarkDuplicate`, `TestMarkDuplicate_OffersTheOtherDirection`, `TestMarkDuplicate_KeepsTheMoreSevereOne`, `TestMarkDuplicateOf_RepositoryRechecksUnderLock`, `mark-duplicate-dialog.test.tsx` |
| R12 | `TestMCP_ARepeatedCommentIsStoredOnce`, `TestMCP_TheLimitsAreForAdministrators`, `TestReportFixCountsFindingsNotCalls`, `TestRequestRetestCountsEveryFinding`, `TestOrganizationLimitHoldsFromTheNextCall`, `TestNoHourlyLimitStillHasTheDay`, `TestDayLimitIsTheOrganizationsChoice`, `TestAllThreeOffStillHasLastStops`, `TestPressIsNotCounted`, `TestRetryTimeIsWhenAllFit`, `TestDailyRefusalSpendsNothing`, `TestBadStoredLimitIsTheDefault`, `TestUncountableChangeIsRefused`, `TestLimitOfOneTenantIsNotAnothers`, `TestRefusalNamesWhoMayChange`, `TestLimitNoticeIsOnePerHour`, `TestSavingMCPPageKeepsTheLimits`, `TestOldClientKeepsTheLimits`, `TestActsLimitsValidation`, `TestQuota_AllOrNothing`, `ai-acts-form.test.tsx` |
| R12c, 30 | `TestManyComments_EachOnItsOwn`, `TestManyComments_RefusedWhole`, `TestManyComments_AreCountedAndAskedAsSingleOnes`, `TestManyComments_AnswerInTime`, `TestMCP_ManyCommentsInOneCall` |
| R12c, 30a | `internal/app/finding`: `TestGatheredComments_OnePerPerson`; `TestManyComments_AnswerInTime`, `TestMCP_ManyCommentsInOneCall` |
| R12c, 31 | `TestManyComments_NeverToAClient` |
| R8c | `TestMCP_WhatFollowsAFixDoesNotEndWithTheCall` |
| R8a | `TestMCP_AFixSaysHowManyAreChecked` |
| R13a | `TestMCP_TheTrailOfAFixIsWhole` |
| R8e, R8l | `TestUpdateFindings_ManyAtOnce`, `TestUpdateFindings_ManyWhereItDoesNotRunAtOnce`, `TestPress_OfSeveralRecordsIsNotCounted`, `TestPress_NoticesGathered`, `confirm-view.test.tsx` |
| R8m | `TestWhyAsks`, `TestAsking_SaysWhoAsksAndWhereItIsSwitchedOff`, `TestAsking_SwitchOffNoConfirmation`, `TestMCP_ConfirmationSaysWhenTheOwnSwitchAsks`, `confirm-view.test.tsx` |
| R8n | `TestAsking_200RecordsOneConfirmation`, `TestAsking_ListRefused` |
| R16 | `TestAIUseCasesSayWhatFollows` |
| R11d | `TestMCPOwnDecision_DB`, `TestMCPOwnDecisionSoleMember_DB`, `TestMCP_AnOwnDecision`, `confirm-view.test.tsx` |
| R11e | `TestMCP_AnUnaskedChangeTakesNoReviewersPlace` |
| 4, 5 | `TestMCP_TheOrganizationDecidesWhenAIAsks`, `ai-acts-form.test.tsx` |
| 8a | `TestMCP_ACommentForTheClientIsNeverSilent`, `TestMCP_AConfirmedCommentKeepsItsAudience`, `TestAddFindingComment_PentestVisibility` |
| 8, 9, 10, 11, 13 | `TestMCP_AskingIsSwitchedOn`, `TestMCP_APersonDecidesWhenAnApplicationAsks`, `TestAskFirstIsForThePersonOfTheConnection`, `TestAskingChosenAtConsent`, `TestAskFirstFollowsTheLastConnection`, `TestTheConsentPageMayStopAsking`, `TestAskFirstIsKeptWhenThePageSaysNothing`, `TestAskFirstIgnoresOtherPeopleAndOrganizations`, `TestAnUnreadableLastChoiceRefusesTheApproval`, `consent-view.test.tsx` |
| 3 | `TestTakingGivenWorkRunsOrNot` |
| 6 | `TestDecide`, `TestEveryChangeRunsAtOnceByDefault`, `TestMCP_AChangeRunsAtOnce`, `TestMCP_TheChoiceIsForAdministrators` |
| 7 | `TestEveryPermissionHasOneGroup`, `TestEveryChangeCanBeAsked` |
| R17, R19, R20 | `TestChangeModeTable`, `TestDecideWithoutFactsNeverLoosens`, `TestChangeModeOf` |
| 12a | `TestAStoredChoiceKeepsItsMeaning`, `TestAnOrganizationCanSwitchAskingBackOn`, `TestMCPChangeModeMigration` |
| R4 | `TestNoToolWidensTheScanScope`, `TestMCP_NoTokenReachesTheScope` |
| 12b | `TestChangeModeRows` |
| R26, R22 | `TestAIChange_IsRecordedInTheSameTransaction`, `TestAIChange_OnlyChangesMadeAtOnceAreRecorded`, `TestAIChange_SameCallTwiceIsOneRow`, `TestAIChangeRecord_AssigneeAndTags`, `TestAIChange_AnOwnDecisionAtOnce` |
| R23 | `TestAIRun_GapOf30MinutesStartsANewRun` |
| R24 | `TestAIChange_SurvivesPersonAndFindingDeleted` |
| R25 | `TestAIChange_EveryChangingToolIsRecordedOrListed` |
| R34, R35 | `TestUndo_RestoresStatusReasonAndAssignee`, `TestUndo_KeepsWhatAPersonTouched`, `TestUndo_AnOwnDecision` |
| R35, R8f | `TestUndo_TakesBackAnAssignment`, `TestUndo_AnAssignmentChangedSinceStays`, `TestUndo_ANameThatIsAnAddressIsNotShown` |
| R36 | `TestUndo_ReadsRightsFresh`, `TestUndo_AnAssignmentNeedsTheRightToAssign`, `TestUndo_FollowsTheKindsOfWhatItPutsBack`, `TestUndo_TheConfirmPageShowsEveryValue` |
| R37 | `TestUndo_OtherTenantIs404`, `TestUndo_AnotherConnectionIsRefused`, `TestUndo_EachChangeHasItsOwnResult` |
| R40, 28 | `TestUndoSeverity_TheOverrideComesBackExactly` |
| R41, 29 | `TestUndoSeverity_ARaiseWaitsForTheSecondPerson`, `TestUndoSeverity_LeavesWhatItMayNotTouch` |
| R42 | `TestUndoSeverity_OneNoticeForEachApprover`, `TestSeverityAsks_OneNoticeForEachApprover` |
| R38 | `TestUndo_ConcurrentHasOneWinner` |
| R39 | `TestUndo_TheToolTakesBackItsOwnChanges`, `TestUndo_AnOwnDecision` |
| Each rule number is used once | `TestAIActsRuleNumbersAreUnique` |
| 14 | `TestAICheckResultNeverMovesFinding`, `TestCommentWithAResult`, `TestAIConclusion`, `confirm-view.test.tsx` |
| 15 | `TestAICheckStaysCurrentOnSameSighting`, `TestAICheckGoesStale` |
| 16, 17 | `TestAICheckOutlivesWhatFollows` |
| 22 | `TestAICheckOneCurrentPerFinding` |
| R27 | `TestNewAIConclusionKnownBy`, `confirm-view.test.tsx` |
| R29, 23 | `TestSettleAIResult`, `TestAICheckOneCurrentPerFinding`, `TestAICheckNewEvidenceReplaces`, `TestAICheckUndecidedDoesNotBlock`, `TestAICheckRepeatedCallIsOneComment`, `TestAICheckTwoAtOnce`, `TestAICheckNeverShowsOneThatDidNotStand` |
| R29a, 24 | `TestAICheckContradictionIsDisputed` |
| 25 | `TestAICheckEndsWhenVersionChanges` |
| R31 | `TestGetFindingHasAICheck` |
| R33 | `TestAICheckMergeOpposite` |
| 21 | `TestAICheckOfReportedFix`, `TestFindingsList_AIChecked` |
| 18 | `TestFindingsList_AIChecked` |
| 19 | `TestAICheckRefusedOnFindingsThatStayWithPeople`, `TestCommentWithAResult` |
| 20 | `TestApproveAndMerge_KeepsAIResults` |

## Planned

- A person chooses the mode of each of their applications, with a confirmation that it is them.
- With `none`, acts that ask today run without the question, within limits per day, listed and reversible.
- With `app`, the question is asked inside the application.
- The finding page shows the result, a person says whether it is right, and a disputed one is listed with what waits for a person.
- Results of work handed to an application and of the platform's own AI are stored the same way.

## Out of scope

- Taking a merge of two findings back. The comments, evidence and tickets have moved to the finding that stays; until that can be
  reversed, `mark_duplicate` always asks first (R8p).
- Assigning to a person by name, and telling people about "Assign to asset owners".
- Closing or dismissing a finding through an AI without a request.
- Settings for a role, a team or a single agent.
- Deleting through an AI.
