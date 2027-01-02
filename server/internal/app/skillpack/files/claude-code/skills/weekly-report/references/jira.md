# The report, from Jira

Numbers are counts of tickets. Use the mode of the search that only counts, if your version has it; otherwise page to the end.

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND issuetype in (\"Finding\") AND statusCategory != Done", "searchResultMode": "count"}}
```

| Number | Search, besides project and type |
|---|---|
| Open now | `statusCategory != Done` |
| New in the period | `created >= -7d` |
| Closed in the period | `statusCategory = Done AND statusCategoryChangedDate >= -7d`, for each status in `done` on its own |
| Past the due date | `statusCategory != Done AND duedate < now()` |
| Open without a due date | `statusCategory != Done AND duedate is EMPTY` |
| Reported fixed, not checked | the statuses in `fix_reported` |
| Waits for a decision | the statuses in `waiting_for_decision` |

- Count each status of `done` apart. "False positive" and "risk accepted" are not fixes.
- Open at the beginning of the period is open now, minus new, plus closed. This is right only if no old ticket was opened again: say "about".
- An average time to fix needs the dates of every closed ticket. Leave it out, unless the person asks for it and there are fewer than 100.
- Not in Jira: what scans found without a ticket, coverage of scans, what is known to be exploited, compliance. Say once that the report is about tickets, not about the state of the systems.
