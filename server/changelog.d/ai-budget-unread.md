### Changed: AI work nobody asked for stops when the token budget cannot be read

- When the monthly token counter cannot be read, automatic triage waits for it and an AI agent's own run is refused (`budget_unavailable`). A person's request still goes on, unless `AI_TRIAGE_BUDGET_STRICT` is on.
- Docs: server/docs/architecture/ai-triage.md, server/docs/configuration/environment-variables.md
