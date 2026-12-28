### Added: a connected AI application can say "fixed" for you, and you decide when AI has to ask

- `report_fix` reports up to 200 findings you work on as fixed. You always confirm it on one page, which shows the findings and what follows: a check on their targets, ticket updates, your automations. If one of them changed since, nothing is done and the page says what changed.
- `withdraw_request` withdraws a request. You get a notice of what was done in your name.
- Comments and requests no longer wait for a confirmation each, once you allow the application "Everyday work" or "Work for you". Existing connections go on asking until then. On My connected AI apps you switch "Ask before each comment" on or off for each application.
- Settings, "When AI has to ask" is one choice for the organization: ask before what is hard to take back (default), ask before every change, or read only. An application makes at most 100 changes an hour and 500 a day.
- Settings, AI: before the built-in AI may confirm findings by itself, the page says if that also updates tickets or starts automations.
- Docs: server/docs/specs/ai-acts.md, server/docs/architecture/mcp-authorization.md, server/docs/architecture/mcp-server.md, server/docs/architecture/ai-use-cases.md
