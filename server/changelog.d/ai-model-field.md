### Changed: choose the AI model from the list of the provider

- In Settings > AI and in the platform console, "Model" now comes after the address and the key and offers the models the provider has. The names are read when the list is opened, and again with the button beside the field. Reading them asks no model a question. Any name can still be typed, also one that is not in the list.
- `POST /api/v1/organization/settings/ai/test` and `POST /api/v1/admin/settings/ai/test` take `models_only`: read the names, send no question. Permission, confirmation, address rules, limit of tries and audit event are those of a test.
- What is missing in the two forms is marked red only after its field was left empty or Save was pressed. Save then goes to the first missing field.
- A connection test no longer replaces a model name typed while it runs, and no longer uses a saved key that is marked for removal.
- Docs: server/docs/architecture/ai-triage.md
