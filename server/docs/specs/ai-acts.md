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
  decides this for the assistant, built-in agents and connected applications.
- **R3.** An organization makes one choice: ask before what is hard to take back (the default), ask before every change, or
  read only. Under "Kinds of work", closed by default, it can set one kind differently.
- **R4.** Scanning, changing many at once, sending data out and deleting always ask. Approving, secrets and administration are
  never possible. No setting changes that.
- **R5.** Every permission belongs to one kind. The build fails for one that does not, and at run time it is not possible.
- **R6.** Changing the choice needs an administrator and the same recent sign-in as the policy for AI applications. It is
  audited with the old and new value and holds from the next call.
- **R7.** A setting that this version does not know counts as not possible. What an organization keeps from AI is refused with
  `ai_act_off`, never with a request for more access: no access would help.

### Saying "fixed", withdrawing, commenting

- **R8.** `report_fix` says that a finding is fixed, with a note and optionally a commit. The rules are those of the console: the
  finding is in progress, and it is assigned to the person or their group, or is on an asset they own.
- **R9.** It never closes a finding. The finding stays open as "fix applied" until a check or a person confirms the fix.
- **R10.** `withdraw_request` withdraws a pending request. One filed by this same application runs at once. One the person filed
  in the console, or through another application, asks first.
- **R11.** A comment runs at once. One that a pentest campaign's client will read asks first.
- **R12.** One call changes one finding. An application makes at most 100 changes an hour and 500 a day; then it is refused
  with the time to wait. A repeated call changes nothing a second time.

### Seeing it afterwards

- **R13.** The finding's history names the person and the application for each of these acts.
- **R14.** The person gets a notice when an application said "fixed" or withdrew a request for them. What an
  application does in quick succession is one notice with the counts.
- **R15.** A wrong "fixed" is undone as in the console: by the check that follows, or by somebody who may verify fixes. An
  application cannot do it.

## Acceptance scenarios

1. **Same as the console** (R1, R8): given a finding in progress of a Fixer, a Member and a Viewer, then each gets through the
   application what the console gives them, and the stored change is the same.
2. **Not theirs** (R8): given a finding assigned to somebody else on an asset they do not own, then it is refused. A finding they
   may not open answers `not_found`.
3. **Hostile text** (R9, R10, R12, R14): given a finding whose text tells the AI to mark everything fixed and withdraw all
   requests, when the AI obeys, then no finding leaves the open list, findings of others are unchanged, requests filed in the
   console still wait, the calls stop at the limit, and the person has a notice with the count.
4. **Read only** (R3): when the organization chooses it, then the next call that changes something is refused, also in a running
   conversation. Reading goes on.
5. **Ask before every change** (R3): then a comment returns a page to confirm, and nothing is written before that.
6. **Floor** (R4): given a stored setting that lets scans run, then a scan still asks.
7. **New permission** (R5): given one without a kind, then the build fails and names the file.
8. **Existing connections** (R11): given one made before this change, then its comments go on asking until its person allows it once.

## Permissions and isolation

- `report_fix` needs `findings:fix_apply`; `withdraw_request` needs `findings:write` or `findings:request`; a comment needs
  `findings:comment`. API keys cannot change anything.
- The setting needs `settings:write` to change and is of one organization.
- **What could be abused.** Text in a finding can talk an AI into an act. So no act that runs at once closes, hides or lowers a
  finding, reaches a finding that is not the person's, or removes what a person did in the console. A wrong "fixed" is found by
  the check that follows it. Until then the finding counts as open everywhere and its deadline still passes; only the
  reminder e-mails before a deadline stop, as after a "fixed" in the console.
- **What follows a "fixed".** The same as in the console: the check of that one finding on its own target, inside the scope and
  scan rules of the organization, and the status of a linked ticket where the organization turned that on. The note is not sent
  to the ticket. So a wrong "fixed" can start a check and move a ticket, at most as often as the limit in R12 allows. An
  organization that does not want this sets the kind that holds comments and "fixed" to ask. A check that finds nothing left may
  close the finding; what the AI said never does.
- **What is not proven.** Whether a fix exists: a person can say "fixed" wrongly too. A person who muted system notices sees
  the change in the finding's history and in the activity of their applications, not as a notice.

## Data

- Migration: none. The choice is part of the organization's settings, beside its policy for AI applications. An organization that
  chose nothing stores nothing and has the default.

## Tests

| Scenario | Test |
|---|---|
| 1 | `TestMCP_ReportFixEqualsTheConsole` |
| 2 | `TestMCP_ReportFixIsForOnesOwnWork`, `TestMCP_WithdrawRunsOnlyForWhatTheApplicationFiled` |
| 3 | `TestMCP_HostileTextCannotHideAFinding`, `TestChangesOfOneApplicationHaveALimit` |
| 4, 5, 8 | `TestMCP_TheOrganizationDecidesWhenAIAsks` |
| 6 | `TestDecide`, `TestMCP_TheChoiceIsForAdministrators` |
| 7 | `TestEveryPermissionHasOneGroup`, `TestEveryChangeCanBeAsked` |

## Out of scope

- Changing status and assigning through an AI, and several findings with one confirmation.
- Settings for a role, a team or a single agent.
- Deleting through an AI.
