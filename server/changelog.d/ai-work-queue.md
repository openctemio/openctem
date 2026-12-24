### Changed: AI triage requests wait in a fair line

- One press comes before a selection of findings, and a selection before automatic triage. People and organizations take turns, so a long list no longer holds everybody else up.
- Two people who ask for the same finding share one analysis.
- When nothing about the finding, the model or the data settings has changed, AI triage shows the last result instead of asking the model again. "Re-analyze" always asks.
- The limit of 10 requests a minute is gone. A person may have 100 requests waiting and an organization 1,000. Automatic findings past that are kept and analyzed when there is room.
- Requests survive a restart, wait while the AI budget is used up, and can be taken back while they wait. Owners and administrators can pause the organization's AI work and see what waits (API; the screens follow).
- Right before the call the rights of everybody who asked are checked again.
- **API:** `POST /api/v1/findings/ai-triage` asks for up to 100 findings. `POST /api/v1/findings/{id}/ai-triage` takes `again` and answers 200 with the last result when nothing changed; a second request for the same finding joins the first instead of answering 409.
- **Upgrade note:** the migration adds columns, tables and indexes and changes no stored row. The API need not stop. Requests that wait during the upgrade are run once.
- Docs: server/docs/architecture/ai-triage.md (The queue)
