# MCP tools: saved views and changes

Spec: [agent-read.md](../../specs/agent-read.md). The server as a whole: [mcp-server.md](../mcp-server.md).

| Tool | Permission | Returns |
|---|---|---|
| `list_saved_views` | `findings:read` | the saved views of the Findings page the person can use: `id`, `name`, `description`, `mine`, `shared_with` (`group`, `organization`); at most 100, with `total` and `more`. Found through `find_tools` |
| `list_findings` with `view` | `findings:read` | the list with this view as its base; the other parameters replace its fields, `filter` narrows |
| `my_work`, part `changes` | `findings:read` | changed findings related to the person, with `changed_at`, and `what` where the history may be read; `changes_cursor` goes back as `changes_after`, `changes_more` says that others follow |

## How a view runs

`withSavedView` (`mcp_read_tools.go`) asks the saved view service for the stored filter as the caller, which checks it again, and lays
the request over it with `filterspec.Overlay`, the same two steps as `GET /api/v1/findings?view=`. The search syntax is added after
that. The page's default filters are left out, because a view says itself what it shows.

## What an application may filter by

`filterCaller` gives every read of findings the fields the caller may use (`findingdetails.FilterFields`), so a tool cannot forget it:
`file_path` and `description` are unknown there, and the search compares the title as it is sent. `filtersByWhatIsSent` refuses them
before that in words that help, also for the stored filter of a view. The conditions are SQL, because totals and pages are
(`sentSQL`): first the condition of the list with its index, then, on the rows found, whether an address or the name of a secret stands in the text;
then only what is in front of it counts. That is stricter than the cleaning in Go, and a test compares both. It uses plain
lookups: with regular expressions a search that finds most of 300,000 findings took ten seconds.

## How changes are read

`FindingActivityRepository.ChangesSince` goes through the history of the organization in the order of time and id, from the cursor on,
20,000 rows at most, and keeps what is on findings related to the person and of a told kind (`findingdetails.ChangeTypes`). It ends
five seconds before now, so that a change still being written is not passed over; one stored later than that is. The cursor is the last row looked at, also when none
of the rows was the person's: the next call goes on from there.

The query decides nothing about who may see a finding. Every id goes through `findingsAsSeen`, the one function that reads findings
for an application, and what it does not return is not in the answer. At most 50 findings come at once.
