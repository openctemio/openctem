### Added: a connected AI application can say "fixed" for you, and you decide when AI has to ask

- `report_fix` reports a finding you work on as fixed, `withdraw_request` withdraws a request. The finding stays open until the fix is checked, and you get a notice of what was done in your name.
- Comments, reported fixes and requests no longer wait for a confirmation each, once you allow the application "Work for you". Existing connections go on asking until then.
- Settings, "When AI has to ask" is one choice for the organization: ask before what is hard to take back (default), ask before every change, or read only. An application makes at most 100 changes an hour and 500 a day.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-authorization.md, server/docs/architecture/mcp-server.md
