### Changed: restricted data goes only to the AI connection it was chosen for

- One rule for the assistant, AI triage and the AI agents: the data class "Restricted" can be chosen for the organization's own AI provider, or for the platform's AI while a platform administrator has marked it as internal.
- The choice belongs to one provider, address and model. After another one, or another mark, the class falls back to "Internal" until an administrator chooses "Restricted" again. A new key changes nothing. The settings page says when a choice ended.
- **Upgrade note:** existing choices stay. One that was made for a platform AI without the mark is kept until that AI's provider, address or model changes, and Settings > AI > Use cases shows a reminder; it can be confirmed there once the platform's AI is marked as internal. Migration `ai_top_level_per_connection` notes the connection beside each existing choice; the API need not stop.
- Docs: server/docs/architecture/ai-use-cases.md
