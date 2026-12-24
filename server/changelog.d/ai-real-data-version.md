### Changed: Real data for an AI model is allowed for the connection on the page

- When the AI connection was changed after the page was opened, turning on real data or secret values is refused: "The connection has changed. Look at it again."
- **API:** `POST /api/v1/organization/settings/ai/masking/real-data` and `.../real-data/secrets` need `version`, taken from `connection.version` of `GET /api/v1/organization/settings/ai/masking`. Without it they answer 409.
- Docs: server/docs/architecture/ai-context-masking.md
