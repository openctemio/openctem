# Fix findings in Jira

## Choose

The statuses `confirmed` and `in_progress` of the settings file:

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND issuetype in (\"Finding\") AND assignee = currentUser() AND status in (\"Confirmed\", \"Fixing\") ORDER BY duedate ASC, priority DESC", "fields": ["summary", "status", "priority", "duedate", "labels", "updated"], "maxResults": 100}}
```

Read each with `getJiraIssue` and its comments. The fixed version of a package is in the ticket only as a claim: take it from the notice of the vendor or from the package registry your repository uses already.

Show the list of tickets you will change and get one yes, as `jira-tools.md` says.

## Record

| Step | Do |
|---|---|
| Start | The move `start_work` |
| Fixed and delivered | One comment, then the move `report_fix` |
| Fixed, not delivered yet | One comment with the branch or pull request. No move |
| Hand-over, question | One comment. If the person names the new assignee, set it with `editJiraIssue`; never guess who |
| Accepted risk | The move `ask_accepted_risk`, or a ticket of the type `exception_type` linked to the finding. Show the text to the person before you create it |

```json
{"tool": "addOrEditJiraIssueComment", "arguments": {"cloudId": "example.atlassian.net", "issueIdOrKey": "SEC-101", "commentBody": "Written by AI: reported as fixed.\nChange: openssl 3.0.14 in the web image, commit 4f2a9c1, delivered on 30 January.\nHow to check: the version in the image, or a new scan."}}
```

A move of the settings file that is not offered or asks for something you do not know: keep the status, and name the move for the person.

The progress is in the tickets: a ticket whose last "Written by AI:" comment says, in any language, that it is reported as fixed is done. Do not write it again.
