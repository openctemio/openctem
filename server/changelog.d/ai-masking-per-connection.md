### Added: your own AI model can get real data; every other connection stays masked

- An organization that uses its own OpenAI-compatible model can let it get names, addresses, people and code from findings as they are, and in a second step secret values too: `POST` and `DELETE /organization/settings/ai/masking/real-data` and `/real-data/secrets`. Off by default; nothing changes for existing organizations.
- Turning either on needs an owner or administrator and re-authentication (whatever the organization's step-up policy), names the address, is audited as critical and is announced to owners and administrators. Changing the AI source, provider or address turns both off.
- The platform's model, named hosted providers and AI workers always get masked data. A secret value that was sent is removed from every answer, comment, stored result and log line.
- `GET /organization/settings/ai/masking` also returns the connection in use.
- Docs: server/docs/architecture/ai-context-masking.md, server/docs/specs/ai-masking-per-connection.md
