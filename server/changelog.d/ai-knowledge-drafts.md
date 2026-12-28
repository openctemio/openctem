### Added: drafts and single-file approval for AI knowledge (API)

- A knowledge document can be written as a draft that is saved on the server, encrypted, and never reaches an AI agent. Sending it makes it wait for approval while the version in use keeps serving.
- Files are approved, rejected (with a reason that stays with the text), renamed, moved, restored from an old version and deleted one by one. Moving a file ends its approval; everybody who wrote in a version counts as its author when a second person must approve.
- An approval is given to the exact text, name and folder that were read, and AI agents get only text that is still exactly what was approved.
- Saving over somebody else's later save answers a conflict with who saved and when.
- A preview question works without an AI agent and can include your own drafts.
- Upgrade: one additive migration, no existing row is changed. The API does not have to stop.
- Docs: server/docs/architecture/ai-knowledge.md
