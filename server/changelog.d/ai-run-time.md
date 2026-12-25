### Fixed: a run of an AI agent gets the time its model needs

- `POST /api/v1/findings/{id}/ai/analyze` ended after 30 seconds, also when the model connection has more time for an answer. The request now follows the connection's time for an answer. When the caller leaves, the run goes on, is recorded and its tokens are counted.

Docs: server/docs/architecture/ai-analysis.md
