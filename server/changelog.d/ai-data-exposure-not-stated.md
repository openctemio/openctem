### Fixed: the AI is no longer told that no data is at risk when nobody said so

- Every new finding holds the data exposure "none". AI triage and AI agents were told this value as a fact. They now get the data exposure only when it is low or higher, as the finding's page shows it.
- Docs: server/docs/architecture/ai-context-masking.md, server/docs/specs/ai-reachability-facts.md
