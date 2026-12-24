### Changed: one cleaner for all text an AI model reads

- Characters that people cannot see are removed from finding text, code, knowledge and tool results before a model or an external application reads them, and before secrets are looked for.
- An order to the model in a code comment, or a message hidden in invisible characters, now marks the analysis: it stays a suggestion and changes nothing on its own. Visible code reaches the model as written.
- Ordinary words of fix advice, such as "enable strict mode", do not hold an analysis back.
- A long text is cut between words, and the names in a tool result are cleaned and masked like its values.
- Docs: server/docs/specs/ai-injection-safety.md, server/docs/architecture/ai-context-masking.md
