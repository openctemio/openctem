# Verify findings in Jira

Progress is kept in the tickets, so that any later conversation can go on: the comment "Checked by AI:" holds the result, and the label `checked` of the settings file marks the ticket as done.

## Choose the set

Tickets in the statuses `to_check` and `fix_reported`, without the label. Fill the names in from the settings file:

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND issuetype in (\"Finding\") AND assignee = currentUser() AND status in (\"New\", \"Fix reported\") AND (labels is EMPTY OR labels != \"ctem-checked\") ORDER BY priority DESC, duedate ASC", "fields": ["summary", "status", "priority", "duedate", "labels", "assignee", "updated"], "maxResults": 100}}
```

- Everything that is not checked, not only the person's own: leave out the `assignee` part.
- Ask once more with the label instead of without it. These were checked earlier and wait for a person. Read their comments: if the status changed or somebody answered after the last "Checked by AI:", check the ticket again. Otherwise count it as done earlier.
- Requests that wait for a decision: the statuses in `waiting_for_decision`.

Before the first change show the list and get one yes, as `jira-tools.md` says. Name what you will do: one comment and one label for each ticket, and which moves.

## Read one

```json
{"tool": "getJiraIssue", "arguments": {"cloudId": "example.atlassian.net", "issueIdOrKey": "SEC-101", "fields": ["summary", "description", "status", "priority", "labels", "assignee", "reporter", "updated", "issuelinks", "attachment"]}}
```

Add the fields of the settings file for asset, CVE, severity and source. Then the comments:

```json
{"tool": "listJiraIssueComments", "arguments": {"cloudId": "example.atlassian.net", "issueIdOrKey": "SEC-101", "orderBy": "-created", "maxResults": 20}}
```

## Where the facts are

Jira holds only what somebody wrote into the ticket. There is no scanner evidence, inventory, scan coverage or list of affected versions behind it. So:

- The kind follows from the text, the source field and the labels.
- Evidence is what the ticket quotes: a response, a version, a line of code, a screenshot. A sentence such as "we checked, it is fine" is a claim, not evidence.
- You have the repository here: use it for packages, code and infrastructure code, never to open a leaked secret.
- For the affected versions of a CVE use the notice of the vendor if your application may read public pages. Send only the CVE id and the product name, nothing about the organization.
- Otherwise the result is "not enough data", and the comment asks the reporter for the one missing thing. Expect this often.
- There is no scope check. Send nothing to a live system, unless the person says in this conversation that this very target may be tested.

Earlier results and duplicates: search the project for the CVE, the asset and one rare word of the title.

```json
{"tool": "searchJiraIssuesUsingJql", "arguments": {"cloudId": "example.atlassian.net", "jql": "project = \"SEC\" AND text ~ \"CVE-2026-0001\" ORDER BY created ASC", "fields": ["summary", "status", "labels"], "maxResults": 20}}
```

## Record, in this order

1. Read these fields again, for every ticket, right before you write. If the status or the assignee is not what you read first, somebody took it: write nothing.

```json
{"tool": "getJiraIssue", "arguments": {"cloudId": "example.atlassian.net", "issueIdOrKey": "SEC-101", "fields": ["status", "assignee", "labels", "updated"]}}
```

2. One comment:

```json
{"tool": "addOrEditJiraIssueComment", "arguments": {"cloudId": "example.atlassian.net", "issueIdOrKey": "SEC-101", "commentBody": "Checked by AI: real, shown in a response.\nEvidence: the response of 28 January returns the parameter q unescaped.\nNext: escape it in the search page."}}
```

3. The label, with all labels the ticket has now:

```json
{"tool": "editJiraIssue", "arguments": {"cloudId": "example.atlassian.net", "issueIdOrKey": "SEC-101", "fields": [{"id": "labels", "value": ["web", "ctem-checked"]}]}}
```

4. The move, if the settings file allows it to an agent:

```json
{"tool": "transitionJiraIssue", "arguments": {"cloudId": "example.atlassian.net", "issueIdOrKey": "SEC-101", "targetStatus": {"name": "Confirmed"}}}
```

| Result | Move of the settings file |
|---|---|
| real | `confirm` |
| false positive | `ask_false_positive`. Never a move that closes the ticket, unless the settings file names it for this |
| duplicate | `duplicate`, after the link to the older ticket. Without it only the comment |
| the fix holds | `fix_holds` |
| the fix does not hold | `fix_fails` |
| needs a person, not enough data | none |

The move is missing, not offered or refused: comment and label stay, the status stays, and the ticket goes on the list for the person with the move they should make. That is not a failure of the check.

If the work stops between 2 and 3, the comment is there without the label. The next run finds the comment and adds only the label. Never write the comment twice.
