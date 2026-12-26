### Changed: more ways of writing a secret are hidden in AI answers

- When secret values may be sent to your own AI model, an answer hides them also when the model shortens, splits or encodes them.
- Ordinary words, paths, host names and weakness ids in an answer stay readable.
- An answer of an AI model that is longer than 256 KB is not used: the triage or check ends with the reason "cut off".
- Docs: server/docs/specs/ai-masking-per-connection.md
