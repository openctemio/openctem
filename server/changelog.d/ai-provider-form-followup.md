### Fixed: the AI provider form says when a key may not list the models, and a press is not lost

- When the provider refuses to list its models (403), the field "Model" and the connection test say that the key may not list them, not that the server has no list. The answer of `POST /api/v1/organization/settings/ai/test` and `POST /api/v1/admin/settings/ai/test` has `list_denied` for it.
- Pressing a button right after leaving a required field empty works at the first try. The red line moved the button away while it was pressed, most often on a phone.
- On a phone, the save bar no longer leaves empty space in a settings page with unsaved changes, and the end of the page scrolls clear of the bar.
- Docs: server/docs/specs/ai-model-field.md
