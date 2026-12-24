### Added: the connection test finds the format of an AI server

- When a server at your own address answers, but not in the format chosen, the test tries the other formats at the same address and selects the one that works. Nothing is saved until you save it.
- API: the answer of `POST /api/v1/organization/settings/ai/test` has `format`; in the console it is `details.format`.
- Docs: server/docs/architecture/ai-triage.md (What a test finds out)
