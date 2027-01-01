### Added: a connected AI application can mark findings as duplicates

- New tool `mark_duplicate`, found with `find_tools`: it folds up to 50 findings into the finding each of them repeats, with the rights, the checks and the history of "Mark as duplicate" in the console. A merge cannot be undone, so the person is always asked first: the page shows both findings of every pair, grouped by the one that stays, with a link to each, and one press confirms the whole list.
- When a pair does not fit, nothing changes and the answer names every such pair with the reason.

### Changed: a finding is never the duplicate of a less severe one

- `POST /api/v1/findings/{id}/duplicates` answers 409 when the finding that would stay is less severe than the one that would be closed. Calls that were accepted before are refused now. The way out is to mark them the other way round: send the less severe finding as the duplicate of the more severe one.
- "Mark as duplicate" in the console shows the severity of each finding. When you pick a less severe one, the same button becomes "Keep the more severe one": this finding stays and the one you picked becomes its duplicate. The tool offers the same.
- Docs: server/docs/architecture/mcp-server.md, server/docs/how-to/connect-your-ai-over-mcp.md, server/docs/specs/ai-acts.md
