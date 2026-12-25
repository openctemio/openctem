### Fixed: a ticket several findings share stays open until the last one is done

- Closing one finding, or claiming its fix, no longer closes a Jira or GitHub issue that another finding still needs. This includes the issue of a duplicate, which belongs to the finding that stays.
- When the last finding is done the issue moves by your mapping: as fixed when any of them was fixed, otherwise by the last verdict.
- On Jira an issue that stays gets one comment, when the connection posts comments.
- Docs: server/docs/specs/shared-ticket.md, server/docs/architecture/ticketing-integration.md, server/docs/architecture/github-issue-ticketing.md
