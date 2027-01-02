# My work, from Jira

One search is enough. Fill the names in from the settings file:

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND issuetype in (\"Finding\") AND assignee = currentUser() AND statusCategory != Done ORDER BY duedate ASC, priority DESC", "fields": ["summary", "status", "priority", "duedate", "labels", "updated"], "maxResults": 50}}
```

- No settings file: use the project the person names, leave out the `issuetype` part, and offer `openctem:setup`.
- New since yesterday: add `updated >= startOfDay(-1)`.
- Decisions that wait: if the settings file has `waiting_for_decision`, search these statuses without the `assignee` part. Say that you cannot tell which of them this person may decide, unless a field of the ticket names them.

Order: past the due date, then priority, then due date. A ticket without a due date has no known deadline: say so, do not call it late or on time.

What a ticket means for the person follows from its status: `to_check` check it, `confirmed` or `in_progress` fix it, `fix_reported` check the fix, `waiting_for_decision` it waits for an approver.

Known to be exploited, the calculated priority, pentest campaigns and what scans did not reach are not in Jira. Say so once under "not checked".
