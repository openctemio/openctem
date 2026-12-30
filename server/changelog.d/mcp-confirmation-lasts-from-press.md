### Fixed: a confirmation for an AI application no longer runs out right after you give it

- A request to confirm an action of a connected AI application now waits 15 minutes for your answer. Once you confirm, the application has 5 minutes to carry it out, counted from your press. Before, both came out of the same 5 minutes counted from when the application asked, so a late press could be refused a few seconds later.
- It still works once, for exactly that action and connection.
- Docs: server/docs/architecture/mcp-authorization.md
