### Added: assistant settings and private conversation storage

- Organization settings for the in-product assistant under Settings > AI (`GET`/`PUT /api/v1/organization/settings/ai/assistant`): on or off (off by default), the most sensitive data class sent to the AI provider (restricted only with the organization's own provider), whether the text sent is kept with each answer, retention (30 days by default, 1 to 365) and per-person limits (30 an hour, 200 a day). Turning it on or widening any of these needs a recent sign-in, is audited as critical and tells every owner and administrator.
- Each person's conversations are private to them in one organization: `GET`/`DELETE /api/v1/assistant/conversations` and `DELETE /api/v1/assistant/conversations/{id}`. Administrators cannot read or delete another person's conversations; API keys and MCP connections are refused. Conversations are deleted once the retention has passed since their last message; a shorter retention applies to kept conversations at once.
- New audit actions `assistant.settings_updated` and `assistant.conversations_deleted`.
- Upgrade: one additive migration (two new tables and a column with a default); the API need not stop and no data changes.
- Docs: server/docs/architecture/ai-assistant-settings.md
