# An AI application can do what its person can do

- Status: Building
- Design: [mcp-server.md](../architecture/mcp-server.md), [mcp-authorization.md](../architecture/mcp-authorization.md)
- Related: [ai-acts.md](ai-acts.md), [mcp-connected-work.md](mcp-connected-work.md)

## Problem

A connected AI application reads findings, comments and reports a fix. For the rest of an ordinary day (scans, tickets, tasks,
reports, scope, assets) it sends its person to the console. Giving it a tool for each task would make every conversation carry
the description of some ninety tools. This spec says how an application reaches all of that work, how a change is shown before
it happens, and what keeps it that way. The tools of each area come with their own specs.

## Requirements

### Three ways

- **R1.** Every task an ordinary person has in the console has one of three ways: the application does it at once; it does it after
  the person confirmed it on our page; or it prepares the case and gives the page where the person does it. Administration stays
  in the console.
- **R2.** Approving, revealing a secret and accepting a fix are always the third way. The tool changes nothing, and its answer says
  that the person still has to act.
- **R3.** The build refuses a new route an ordinary person can use when it has none of the three ways. The routes without one today are
  in a list that only gets shorter. An exception needs a reason in that list.

### Few tools in the list

- **R4.** The tool list holds the tools of a normal day, at most 20 and 26,000 bytes. A test measures both.
- **R5.** `find_tools` takes a job in a few words, in English or Vietnamese, with or without accents, and answers up to five tools
  with their description and arguments, the best first. It names what this connection can run now, and what it could if its person allowed it one more scope (R7a): the rule is
  the one of the tool list.
- **R5a.** `find_tools` never lets an application believe that a job can be done because some tool shares a word with it. When no tool does the
  job and the job is in a fixed table, it answers `state`, `page` and `text` and brings no tool. `page_only`: the job stays with a person on
  purpose (deciding a request, changing the scope, deleting, starting a scan, passing the gate). `not_built`: no tool does it yet (creating a
  task or a ticket, reading scans). `page` is the link, `text` says what the person does there.
- **R5b.** The table is in one place (`mcp_page_jobs.go`), has at most 30 rows and is the same for everybody: it says nothing about rights.
  A tool that comes to do such a job takes its place by its own words, without an edit of the table.
- **R5c.** A tool that exists and is neither offered nor one of R7a is not hinted at: outside the table the answer is that of a server without the tool, and a
  job of the table that such a tool does is answered like any other job. When tools come and none of them names more than half of the words of the job, `next` says
  that they are only the nearest by their words.
- **R5d.** No tool makes a file. Asked for an export, a CSV or a spreadsheet, `find_tools` says so and names the way: `list_findings` with the
  filter, whose `console_url` opens the Findings page with that same filter, where the person exports under their own right to export. The
  link holds the filter and never a row; a saved view, or a filter the page cannot show the same way, has none.
- **R5e.** The server's own text and the description of `find_tools` name only kinds of work that a tool does. Every example of a call in the
  built-in guides is one that its tool takes.
- **R6.** `read_with` runs a found tool that reads, `change_with` one that changes something. A runner is replaced by the named tool before
  any check: permission, module, kind of work, confirmation and audit entry are those of the named tool with its own arguments.
  `read_with` refuses a tool that changes something. `change_with` is announced as able to delete, so no application shows it as harmless.
- **R7.** Through a runner, a name that does not exist and a tool that this connection may not run get the same answer. The one other
  answer is the request for a wider scope, given only when the person holds the permission.
- **R7a.** A tool that changes something and that the person may use, that the organization offers, and that only this connection does not
  carry is shown, by `find_tools` with the words "Not allowed for this connection yet" (`tools/list` keeps the plain description). Calling it
  changes nothing and asks for the narrowest scope that gives it,
  together with the scopes the connection has. (`TestMCPList_ShowsWhatThePersonCouldAllow`, `TestMCPChallenge_NarrowestScope`,
  `TestMCPChallenge_RepeatsWhatTheConnectionHas`)
- **R7b.** The same scope is asked for once in ten minutes for a person, organization and application. A call in between answers in words that
  the person has the right and only the connection lacks it. (`TestMCPChallenge_AsksOnce`)
- **R7c.** For an API key and a connection made with a code from another device, the list stays as it was.
- **R8.** A tool that is not in the list still answers under its own name.

### What a connection may carry

- **R9.** "Read for you" (`mcp:read`) and "Work for you" (`mcp:write`) are new scopes. They stand for what the person may read or change,
  apart from administration, approvals and secrets. What counts is the person's permissions at the moment of each call, never those
  of the day they allowed it.
- **R10.** The permissions of both scopes are pinned in a file that a test compares. Giving a role another permission widens neither scope.
- **R11.** No existing connection gains them: the person allows them on the consent page. That page says in plain words what always waits for
  the person: deleting for good and widening what may be scanned. An organization can leave the scope out, or allow reading only.
  The policy page says the same about both scopes, and promises no confirmation for acts that run at once. Nor does the consent page:
  with "Everyday work" or "Work for you" granted, it names what the organization allows at once as the exception.
- **R11a.** An application that follows the 401 of the MCP endpoint asks for every read scope, "Read for you" with it. When it asks for
  narrower reading too, that line comes first on the consent page and is a choice, on at the start: without it the application reads
  only the parts its text names. Those get no lines of their own; what is not granted and what changes data still does. The connection and the token answer then name only what was given. An approval that does not say
  "yes" to an offered choice, as from an older page, gives the narrower reading. The scopes are those of the one request, answered
  once, so no call widens them. The next sign-in of the same application starts from this person's last answer. Nothing else is
  asked: the scopes that change something keep their own rules.
- **R11b.** An organization that leaves "Read for you" out gives less, and the sign-in goes on with the rest.
- **R12.** Deleting for good and widening what may be scanned always ask. No setting lowers that. Every other change, also scanning,
  sending data out and changing many at once, runs or asks as the organization and the person chose
  ([ai-acts](ai-acts.md), R3 and R4).
- **R13.** Three permissions that also stand for a decision or a secret are carried for one narrower act each: asking for a retest
  (`findings:verify`), asking to change what may be tested (`attack_surface:scope:write`), and the names and counts of leaked accounts
  (`findings:credentials:read`). A tool that does not name that act is refused. For each of the three a test calls the tools
  with hostile arguments: none closes a finding, changes the scope or returns a password.
- **R13a.** Starting the organization's own AI (`ai:work:assign`) is carried by no scope: it spends the organization's AI budget, so only a
  signed-in person starts it. A tool for it needs its own change, with the page that shows the estimate and checks the budget, and a new
  consent for every connection made before.
- **R13b.** Taking work a person gave their application (`ai:work:assign_own`) is carried by its own scope, `mcp:work.take`, and by no other:
  whoever allowed `mcp:write` did not allow it with that. Every permission is named in one of two lists, carried by a wide scope or
  left out, so a new one is decided by a person and never slips in.
- **R14.** A tool can belong to several kinds of work; the strictest counts. It can need several permissions, and more of them for some
  arguments.

### One card for every change

- **R15.** A change that waits is described by the server in one form: what is done, how many records and which, their severities, each value
  before and after, what stays as it is and why, what follows, what is lost for good, who receives data and whether they belong to
  the organization, whether it can be undone, whether another person decides, and whether the person signs in again.
- **R16.** A record the person may not open is counted as "not found, or not yours to open", never named.
- **R17.** What the AI wrote is a value of its own, shown as the AI's. A name from outside stays on one line and is never applied as markup.
- **R18.** The card shows everything or offers no Confirm: an act, value or consequence it has no words for, numbers that do not add up, and
  records that cannot be opened all count as not shown. The server refuses such a change before anybody is asked.
- **R19.** One change covers at most 200 records.

## Acceptance scenarios

1. **Found** (R5, R8). A person asks to withdraw a request. `find_tools` answers `withdraw_request` first with `run_with: change_with`.
2. **Not hinted at** (R5, R7). Someone who may not read pentests looks for campaigns: `find_tools` names none, and `read_with` answers
   `list_campaigns` as it answers a name that does not exist.
2a. **Not possible here** (R5a). Asked for "run a scan" or "create a task to fix this and give it to someone", in English or Vietnamese, `find_tools` says that no tool does this,
   names the page, and brings no tools. Asked to "approve this request", it says the same to a person with the right and to one without.
   Asked to "export my findings to Excel", it names the link to give.
3. **No way around** (R6). `read_with` with `withdraw_request` changes nothing and says to use `change_with`, which then asks as always.
4. **Old connection** (R11). A connection allowed "Read findings" lists its tools as before and gets no change tool.
4a. **The person takes "Read for you" away** (R11a). The application asked for findings, assets and "Read for you". The token answer names
   findings and assets, tools of other areas are not listed, and signing in again starts without it.
4b. **The organization allows findings only** (R11b). The page shows "Read for you" as not allowed, and the sign-in succeeds with findings.
5. **Hidden value** (R18). A stored change with a field the page has no words for has no Confirm button, only Refuse.
6. **New route** (R3). A developer adds a route for ordinary people without a way: the build fails and names the three.

## Permissions and isolation

- Who may do it: the person's permissions at the moment of the call, narrowed by the scopes and by the organization's choice of when AI asks.
- Data scope and another organization: those of the named tool. The tenant comes from the connection, never from an argument.
- What could be abused, and what stops it: text in a finding that tells an application to run another tool. Finding a tool grants nothing,
  a change that is hard to take back waits on our page, and the page shows what the server worked out. `find_tools` answers text
  compiled into the server only.
- Audit: the named tool, as if it had been called directly.

## Data

- Migration: none.
- Existing data: unchanged.
- Size: a described change is at most 28 KiB.

## Interface

`find_tools {job}`, `read_with {tool, arguments}`, `change_with {tool, arguments}`. A change is stored as `mcp.change` with one value, `view`
(`internal/infra/http/handler/mcp_change_view.go`).

## Out of scope

- Correcting a value on the card before the press, and carrying a change out on the press itself.

## Tools to build next

`not-yet` in `testdata/agent_routes_web_only.txt` means that a tool is owed. These come next, in this order, each together with its
routes or soon after them. A change asks or runs by the same table as every other one (`aiact`), and a read follows what the person may see.

1. **Reviewer of a finding:** set and clear it, for one finding and for many, and who could review it.
2. **Who contributed** to a finding.
3. **Questions on a finding:** ask, answer, take back, and who can be asked.

## Tests

| Requirement | Test |
|---|---|
| R1, R3 | handler `TestOrdinaryWorkHasAWayThroughAnApplication`, `TestEveryRouteHasAnAIAgentDecision` |
| R2 | handler `TestMCPCanRequestButNeverApprove` |
| R4, R8 | handler `TestToolList_IsTheNormalDay` |
| R5 | handler `TestFindTools_BringsTheRightToolFirst`, `TestFindTools_NamesOnlyWhatMayRun`, `TestEveryFoundToolIsAskedFor` |
| R5a, R5b | handler `TestFindTools_SaysThatNoToolDoesIt`, `TestPageJobs_NamePagesThatExist`, `TestPageJobs_LeaveOtherJobsAlone`, `TestPageJobs_GiveWayToATool` |
| R5c | handler `TestFindTools_AHiddenToolIsNotHintedAt`, `TestFindTools_NearestIsNotEnough` |
| R5d | handler `TestFindTools_SaysThatNoToolDoesIt`, `TestFindingsListLink_IsTheSameFilter` |
| R5e | handler `TestServerText_NamesOnlyWorkWithATool`, `TestGuides_EveryExampleFitsItsTool` |
| R6, R7 | handler `TestRunners_AreTheNamedTool`, `TestMCPToolLabelsSayWhatChangesData` |
| R9, R10 | mcpoauth `TestWideScopesFollowTheKindsOfWork`, `TestWideScopesArePinned` |
| R5, R6 | server `TestMCP_FindToolsNamesOnlyWhatTheCallerMayUse`, `TestMCP_NoToolShowsWhatTheCallerMayNotSee` (each call by name and through `read_with`) |
| R11a | mcpoauth `TestWideRead_IsGrantedOnlyWhenChosen`, `TestWideRead_AnswerCannotBeChanged`, `TestWideRead_StartsFromTheLastAnswer`, `TestWideRead_TerminalSignIn`; web `consent-view.test.tsx` |
| R11b | mcpoauth `TestPolicyWithoutTheBroadReadingStillSignsIn`, `TestWideRead_NotOfferedWhereItWouldGiveNothing` |
| R12, R14 | aiact `TestDecideAct`, handler `TestMCPCanRequestButNeverApprove` |
| R13 | mcpoauth `TestOnlyTheseAreCarriedForANarrowerAct`; for `findings:verify` handler `TestRequestRetest_HostileArguments` and `TestMCP_RequestRetestStaysInItsLimits`; the hostile calls for the other two come with their tools |
| R13b | mcpoauth `TestOwnScopeOnly_IsOnItsScopeAndNoOther`, `TestEveryPermissionIsInOrOut` |
| R15 to R19 | handler `TestChangeView_Message`, `TestChangeView_RefusesWhatCannotBeShown`, `TestChangeActsHaveWords`; web `change-card.test.tsx` |
