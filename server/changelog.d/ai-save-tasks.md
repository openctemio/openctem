### Added: an AI application can save remediation tasks

- `save_tasks` creates or changes up to 20 remediation tasks through an AI connection, with the rights and data scope of the person. Findings already in a task or with their own issue are left out and named. Nothing is sent to a tracker.
- `list_remediation_groups` says per group how much is already in a task, has an issue or is not confirmed, who owns the assets, and takes `without_task`.
- A connection refused for a missing permission is now asked only for the permissions the call lacks.
- Docs: server/docs/how-to/connect-your-ai-over-mcp.md
