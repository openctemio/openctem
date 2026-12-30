# A CVE, from Jira

Jira knows only what somebody wrote into a ticket. It has no inventory and no scan results. So an answer from Jira is about tickets, not about systems.

Search the whole project, closed tickets included:

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND text ~ \"\\\"CVE-2026-0001\\\"\" ORDER BY priority DESC, updated DESC", "fields": ["summary", "status", "priority", "duedate", "assignee", "updated"], "maxResults": 50}}
```

If the settings file has the field `cve`, search it too. Then once for the name of the product, because a ticket may name only that.

Answer: how many tickets, which are open, for which asset, who has them, what they say about a fix (as a claim of the ticket). Then always:

- No ticket means "nobody wrote a ticket about it that you can see". Never say "not affected".
- Which systems run the product cannot be told from Jira. Name who can: the owner of the product, an inventory, a scan.
- Whether it is being exploited and which version repairs it are not in Jira. Give them only from the notice of the vendor, if your application may read public pages, and say so.
