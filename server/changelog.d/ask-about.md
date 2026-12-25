### Changed: the assistant remembers what each question was about

- A question is stored with the record or the filtered list that was open when it was asked, by type and id. The AI model gets it with the conversation, so "and this one?" is understood after you moved on. Text typed into a search is never stored or sent.
- Migration `20261225035052` adds a column to the assistant's messages. It rewrites nothing.
- Docs: server/docs/architecture/ai-assistant.md
