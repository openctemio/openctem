# A finding as a ticket

## Look for the same finding

Search the project for the system, the CVE and one rare word of the title, closed tickets included:

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND text ~ \"shop.example.com\" ORDER BY created DESC", "fields": ["summary", "status", "labels"], "maxResults": 30}}
```

A closed one with the same problem: it came back. Say so, and let the person choose between opening it again and a new ticket.

## Create it

Type, project and fields come from the settings file. If Jira wants a field that you do not know, ask the person; never fill in a guess to get past it.

```json
{"tool": "createJiraIssue", "arguments": {"cloudId": "example.atlassian.net", "projectKey": "SEC", "issueType": "Finding", "summary": "SQL injection in the search page of the web shop", "description": "Written by AI from the notes of the tester.\n\nWhat is wrong\n...\n\nHow to repeat it\n1. ...\n\nWhat to change\n...", "priority": "High"}}
```

- One ticket for one finding. Several: show the list of titles and get one yes, then create them one after another.
- A ticket is read by everybody in the project. An open hole with a complete way to use it belongs into a project with limited access: if you do not know who can read this one, ask before you create it.
- No answer after creating: search for the title before you try again.
- Do not set the assignee unless the person names one.
