# Working through a connected AI application

- Status: Building
- Design: [MCP authorization](../architecture/mcp-authorization.md), [MCP server](../architecture/mcp-server.md)

## Problem

People ask an AI application they connected about their work in OpenCTEM. It should give them what the web console gives
them, no more and no less. Today a person whose role is to fix findings can ask for a decision in the console, but not
through their application. And nobody can tell which parts of the product an application can reach.

## Requirements

### Same request, same rights

- **R1.** Whoever may file a false-positive or accepted-risk request in the console (`findings:write` or
  `findings:request`) may file it through a connected application they approved for it. Nobody else may.
- **R2.** The request is the one the console files: same checks, pending, in the person's name. It also names the application.
- **R3.** It never decides itself. The person it was filed for cannot approve it, also when they are the only approver.
- **R4.** A finding the person may not open, or of another organization, answers exactly as one that does not exist.
- **R5.** An application gets only the permissions its person holds at that moment. API keys file nothing.
- **R6.** A connection without the scope is asked to get it only if the person holds one of the two permissions.

- **R6a.** The organization's channels (chat, webhook, shared mailbox) hear that such a request waits, in the platform's own words
  with a link: neither what the AI wrote nor which finding it is about. The approvers read both in the console. The same holds for
  requests of the platform's own AI. A request a person makes reads as before.

### A map that stays complete

- **R7.** Every REST route has one recorded decision: the tool that does the same, or a reason from a fixed list.
- **R8.** The build fails for a route without a decision and for a decision whose route or tool does not exist, and names the line.

### Reading a finding

- **R9.** Each finding an application gets has its deadline and the address of its page, which names the organization.
- **R10.** `get_finding` adds parts on request: why the priority, moves, requests, retests, ticket, task. Each part checks the
  permission and module of its own route. A refused or failed part says so in words; the rest still comes.
- **R11.** The finding is read as the person first. If they may not read it, no part is read, and the answer is the one for a missing finding.
- **R12.** Parts hold states, times, ids, links and titles, never the reasons people wrote. Description, place, evidence, comments and history follow
  [their own rules](mcp-finding-details.md): `details_available` says whether they can be had, `details_reason` why not. `left_out` names each of these that was asked for and did not come, with the reason.
- **R13.** A list in a part has at most 20 rows, its total, and `truncated` when it was cut.

### The same list as the page

- **R14.** For a connected application `list_findings` starts with the defaults of the Findings page: open ones, no compliance
  checks, informational ones as the organization chose. `left_out` counts what this hides, within what the person may see.
- **R15.** A filter the application sets is kept. API keys and calls with `updated_after` get no defaults, so scripts do not
  change and a client that polls also sees what was closed.

### What is waiting for me

- **R16.** `my_work` gives the counts of the person's Inbox, their findings by deadline, their open requests and those decided
  since a given time, requests they may decide, tasks, and pentest campaigns. Each short list has at most five rows.
  Checklist items assigned to the person appear only as a count (`waiting.checklists`: checklists of
  open campaigns with such items left, where the person's campaign role may record a result).
- **R17.** A count is the one the console shows for the same data. What the connection may not read is named in `not_included`,
  never shown as zero. Findings kept away from AI applications are left out.
- **R18.** The answer carries a `cursor`; sent back as `since` it narrows the decided requests. It reaches back at most 90 days.

### Tasks

- **R19.** `list_tasks` gives the person's own tasks and their groups' (or every one they may see), unfinished ones by default,
  soonest deadline first, paged. `get_task` adds its tickets and its findings. Both count what the person may not see.
- **R20.** Tasks have their own scope, `mcp:tasks.read`. A connection made before it reads no task until its person allows it.
- **R21.** A task's description and notes are not sent, and the answer says so.

### What became of it

- **R22.** `get_status` gives the state of a request or of a confirmation, and how long to wait before asking again. Re-checks
  have their own rule ([R8l](ai-acts.md)).
- **R23.** A request is shown only to someone who may open its finding. A confirmation is shown only to the connection that
  asked for it. Anything else answers `not_found`. Asking changes nothing.

### Protocol revisions

- **R24.** The handshake ends in the revision the application asks for, among `2024-11-05`, `2025-06-18` and `2025-11-25`. An
  application that names none, or an older one, gets the first. A newer one gets the last.
- **R25.** A later request that names a revision the server does not speak is refused with HTTP 400 and the list it does speak.

## Acceptance scenarios

1. **Remediator, Remediation lead, Member** (R1, R2): given a finding they may open, when they file the same request in the console and
   through an application, then both are stored alike and pending, the finding is unchanged, and the second names the application.
2. **Viewer** (R1, R6): then both are refused, nothing is stored and no wider access is offered.
3. **Hidden finding** (R4): given one of another organization, one outside the person's assets and an unknown id, then each answers `not_found`.
4. **Own request** (R3): given an owner who is the only approver, when they approve their application's request, then it is refused and stays pending.
5. **API key** (R5): then refused.
5a. **Channels** (R6a): given a request through an application, then the stored message has no word of its justification and no title of
   the finding, before and after the decision. Given the same request from the console, then the message is as before.
6. **Other statuses** (R1): when the tool is asked to start, fix or close a finding, then it refuses.
7. **New route** (R7, R8): given a route added without a line in the list, then the test fails and names the route and the file.
8. **Hidden finding with parts** (R11): given a finding of another organization, outside the person's assets, of a campaign they
   are not in, or an unknown id, when all parts are asked for, then the answer is `not_found` and nothing was read.
9. **A part without its permission** (R10): given no right to remediation tasks, then the task part says so and the rest comes.
10. **Text stays out** (R12): given a finding with a description and code, then neither is in the answer and it says they were left out.
11. **Page defaults** (R14, R15): given one closed finding the person sees and one they do not, then the list has neither and
    `left_out` says one. With `state=closed` the first is listed. A key gets both kinds at once, as before.
12. **My work** (R16, R17): given two people with a finding and a request each, then each sees their own, the counts equal their
    Inbox, and tasks outside the connection's access are in `not_included`.
13. **Since** (R18): given a request rejected two days ago, then it is listed by default and not with the last cursor.
14. **Tasks** (R19, R20, R21): given two people with a task each and one task whose findings the person may not open, then
    `list_tasks` gives theirs, `assignee=all` both visible ones, and the third is `not_found`. No description is in an answer.
15. **Older connection** (R20): given a connection without the tasks scope whose person may read tasks, then the tool asks for
    that scope. A person who may not read tasks is refused.
16. **Status** (R22, R23): given a filed request, then it is pending, then rejected once someone rejects it. A person who may not
    open the finding, and a member of another organization, get `not_found`.
17. **Confirmation** (R23): given a comment waiting for confirmation, then its own connection sees it pending and another one of
    the same person gets `not_found`. The comment is not written by asking.
18. **Revisions** (R24, R25): given a real client library of each kind, then both finish the handshake, list the tools and call one.

## Permissions and isolation

- Who may do it: `findings:write` or `findings:request`, the same pair as the REST route. A test compares the tool's
  permissions with its route's, so neither can change alone.
- Data scope and organization: the finding is read as the person before anything else happens.
- What could be abused: text in a finding could talk an application into filing a false request. It changes no finding,
  is marked as written by the application, allows one pending request for each finding, and a second person decides it.
- `my_work` opens with `findings:read` or `pentest:campaigns:read`, `get_finding` with `findings:read`. Tasks also need
  `findings:remediation:read` and the remediation module, requests to decide `findings:approve`.
- `list_tasks` and `get_task` open with `findings:remediation:read` and need the remediation module; the findings of a task also
  need `findings:read`. A pentest finding is never the main finding of a task, so no campaign's rule is passed by.
- `get_status` opens with `findings:read`.
- Titles are text from outside. They stay marked as untrusted, as before.
- Audit: each call is recorded as before (`mcp.tool_called`), refused ones too.

## Data

- Migration: none. Connections that already have the scope keep it. It gives `findings:request` only to people who hold it.

## Interface

The scope `mcp:findings.propose` stands for both permissions. Its text on the consent page does not change. The scope
`mcp:tasks.read` is new and reads as "Read remediation tasks".

## Out of scope

- Sending details and evidence of findings. That needs a decision of the organization and has its own rules.
- Any new kind of request, and approving through an application.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R4 | `internal/server`: `TestMCP_RequestThroughAnApplicationEqualsTheWeb` |
| R1 | `internal/infra/http/handler`: `TestMCPToolsAndPromptsMatchTheirRESTRoutes` |
| R3, R4 | `internal/server`: `TestMCP_RequestKeepsTwoPeopleAndDataScope` |
| R5 | `internal/infra/http/handler`: `TestProposeForAPersonWhoMayOnlyAskForADecision`; `pkg/domain/mcpoauth`: `TestScopesFor` |
| R6 | `internal/infra/http/handler`: `TestProposeAsksForTheScopeOfWhoeverMayRequest` |
| R7, R8 | `internal/infra/http/handler`: `TestEveryRouteHasAnAIAgentDecision`, `TestAIAgentRouteListRefusesMistakes` |
| R9, R10, R11, R12 | `internal/server`: `TestMCP_FindingPartsStayInsideWhatTheCallerMayRead` |
| R10 to R13 | `internal/infra/http/handler`: `TestGetFindingReadsNoPartOfAHiddenFinding`, `TestGetFindingNamesWhatItLeavesOut`, `TestGetFindingKeepsTheRestWhenAPartFails` |
| R14, R15 | `internal/server`: `TestMCP_ListFindingsCountsWhatThePageLeavesOut`; `internal/infra/http/handler`: `TestListFindingsHasThePageDefaultsForAConnectedApplication` |
| R16, R17, R18 | `internal/server`: `TestMCP_MyWorkEqualsTheInbox`; `internal/infra/http/handler`: `TestMyWorkSince` |
| R19, R20, R21 | `internal/server`: `TestMCP_TasksStayInsideWhatTheCallerMayRead`, `TestMCP_TasksHaveTheirOwnScope`; `internal/infra/http/handler`: `TestListTasksArguments` |
| R22, R23 | `internal/server`: `TestMCP_StatusOfARequest`, `TestMCP_StatusOfAConfirmationIsForItsConnection` |
| R24, R25 | `internal/infra/http/handler`: `TestNegotiateProtocol`, `TestProtocolHeader` |
