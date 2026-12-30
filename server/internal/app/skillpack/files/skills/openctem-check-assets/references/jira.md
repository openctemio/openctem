# A system, from Jira

Jira has no inventory. It can only tell which tickets name the system. Search the asset field of the settings file, if there is one, and the text:

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND text ~ \"\\\"shop.example.com\\\"\" ORDER BY statusCategory ASC, priority DESC", "fields": ["summary", "status", "priority", "duedate", "assignee", "updated"], "maxResults": 50}}
```

Answer: open tickets, closed tickets, who works on them. Then say plainly what Jira cannot tell: what runs there, which ports are open, who owns it, whether and when it was scanned, and which systems have no owner. No ticket is not good news and not bad news.

The person who has most tickets of the system is a hint for the owner, not the owner.
