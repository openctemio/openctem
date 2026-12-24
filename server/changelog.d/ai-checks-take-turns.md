### Changed: AI checks of several connections take turns

- When AI checks wait on several AI connections, each connection gets one started in turn. A connection that is paused or has no free place costs the others no turn.
- Docs: server/docs/specs/ai-work-queue.md
