### Added: what becomes of a question to the AI

- **Read before upgrading:** whoever may open a finding now reads what the AI wrote about it, as the comment of a colleague. Until now that also needed `ai_triage:read`. The built-in roles have it already, so only custom roles without it see more. What was sent to the model and what it cost still needs `ai_triage:read`. The client of a pentest campaign no longer gets the AI's answers on findings published to them, and cannot ask for them.
- `GET /findings/ai-triage/requests` lists the findings a person asked the AI about in the last 30 days: what needs a look first, then what waits with its place in the queue, then the rest. Only findings the person may open now are listed and counted.
- Who asked is told in the bell when the AI has ended. More answers add to the same unread notice, which names no finding.
- "Keep it as it is": a person notes that they looked at an answer that differs from the finding. One look counts for everybody, with name and time. The finding does not change.
- An answer names the person whose AI it is, and so does the audit log. An AI agent can no longer be made the assignee of a finding, a task or a campaign; it helps the person who holds the work. What was assigned before stays.
- Findings that are equal share one answer of an AI check. At a finding of another asset that answer no longer shows the name of the asset it was given about, and "together with others" counts only what the reader may open.
- "Ask again" on a finding that has not changed is paid at most 3 times a day, then the answer says from when it works again.
- Migrations: a new table for who looked at an answer, and one empty column on the answers of AI checks. Both are quick on a large database.
- Docs: server/docs/specs/ai-question-results.md, server/docs/architecture/ai-triage.md, server/docs/architecture/ai-analysis.md, server/docs/architecture/authorization-matrix.md
