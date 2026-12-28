# Reading what a person has set up and what changed

- Status: Building
- Design: [read.md](../architecture/mcp-tools/read.md)
- Related: [agent-tools.md](agent-tools.md), [mcp-connected-work.md](mcp-connected-work.md), [mcp-finding-details.md](mcp-finding-details.md)

## Problem

A person works with their own saved filters, and comes back to see what happened in between. A connected AI application knows
neither: it rebuilds a filter from memory, and reads whole lists again to find the few rows that changed. Reading one finding
with its evidence, comments and history has its own spec.

## Requirements

### Saved views

- **R1.** `list_saved_views` gives the saved views of the Findings page the person can use in the console: their own and those
  shared with their groups or the organization. It names no owner.
- **R2.** `list_findings` takes `view`, the id or the exact name of one. The answer is the one the page gives for this view: the
  filter runs as the person who asks, within what they may see, and none of the page's default filters is added.
- **R3.** What else the call names replaces the view's filter field by field, as on the page. `filter` in the search syntax narrows further.
- **R4.** A view the person may not use and one that does not exist get the same answer. A name that fits several views is not guessed.
- **R5.** A key without a person has no saved views.

### Changes

- **R6.** `my_work` adds `changes`: the findings related to the person on which something happened since a moment, each once, oldest
  first. Related means what "related to me" means in the console: assigned to them or their group, or on an asset they own.
- **R7.** Each finding is read as the person now. One they may not open any more, or that is kept away from AI applications, is left out.
  So is one of an asset that is out of scope, as in the lists.
- **R8.** While the application may not read the history of a finding, its title and the time of the change still come. `what` names the kinds of change. It is history, so it comes only where the
  application may read it. No text of a person, no name and no reason is in it.
- **R9.** A comment for the organization only is not told of, not even that there is one. Of a pentest finding only what its client sees
  in the console is told, to everybody: a new status, a request to test again, a comment for the client.
- **R10.** `changes_cursor` goes back as `changes_after`. Going on from it repeats no change and misses none that was
  stored within 5 seconds of its own time. One that is stored later than that, behind the cursor, is not told. `changes_more` says that
  others follow at once.
- **R11.** One call looks through a fixed number of changes, however many the organization has.

## Acceptance scenarios

1. **Same as the page** (R2, R3): given a view of critical findings, when it is opened on the page and through the application, alone,
   with another severity, with a status and with a search, then both lists are equal each time.
2. **Somebody else's view** (R1, R4): given a view of a colleague that is not shared, then it is not listed, and asking for it reads
   as asking for one that does not exist.
3. **Two views with one name** (R4): then the tool asks for the id and lists nothing.
4. **My changes** (R6, R7): given a change on a finding of the person, of a colleague, outside their assets, of a campaign they are not
   in and of another organization, then only the first is told.
5. **The history switch** (R8): given the organization's switch is off, then the finding is there without `what`; once it is on, the kinds are.
6. **Internal comment** (R9): given a new comment for the organization only, then nothing is told; a comment for everybody is.
7. **Going on** (R10): given many changes at the same instant and a stretch without any of the person's, then page by page each comes once.
8. **Pentest client** (R9): given a published finding of a client, when the team comments, assigns it or asks for a decision, then nothing
   is told; a comment for the client and a new status are.
9. **Large organization** (R11): given 200,000 changes, then one call looks through 20,000 at most.

## Permissions and isolation

- Who may do it: `findings:read` for both, the permission of the findings list. The console's view list opens with the permission of its page.
- Data scope and organization: the organization comes from the connection. Lists run through the findings list; each changed finding
  goes through the function that reads a finding for an application.
- The cursor holds the time and the id of the last change looked at, which may be on a finding the person cannot see. So it tells when
  something last happened in their organization, not what or where. A changed cursor only moves the person's own place.
- What could be abused: names of views and titles are text of people and stay marked as untrusted. A shared view shares a filter, never rows.
- Audit: each call is recorded as before.

## Data

- Migration: none. The changes are read from the history of findings by its index on organization and time.

## Out of scope

- Saving, changing and sharing views. Views of other pages.
- Changes of tasks, tickets and scans.

## Tests

| Requirement | Test |
|---|---|
| R1 to R4 | `internal/server`: `TestMCP_ASavedViewGivesWhatThePageGives` |
| R4, R5 | `internal/infra/http/handler`: `TestListFindings_ASavedViewIsNamedClearly` |
| R6 to R9 | `internal/server`: `TestMCP_MyWorkTellsWhatChanged`, `TestMCP_ChangesTellAPentestClientNothingOfTheTeam` |
| R10 | `internal/server`: `TestMCP_ChangesPageByPage`; `internal/infra/http/handler`: `TestGatherChanges`, `TestMyWork_ChangesAfter`, `TestMyWork_NoChangeIsPassedOver` |
| R11 | `internal/server`: `TestMCP_ChangesLookThroughNoMoreThanTheirScan` |
