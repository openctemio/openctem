### Changed: one question an AI model answers too late no longer slows down the others

- A connection uses fewer requests at the same time when the model has too much to do. A single late answer, while the other requests are answered quickly, does not count as that any more.
- Docs: server/docs/specs/ai-speed-adjusts-itself.md
