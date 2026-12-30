### Fixed: AI work keeps the turn of each connection when a worker gets free

- With every worker of a server busy, a worker that got free while the queue was being looked at could start a run of a connection further on, and the connection whose turn it was waited one more round. It now gets the next run.
- Docs: server/docs/specs/ai-work-queue.md (R22)
