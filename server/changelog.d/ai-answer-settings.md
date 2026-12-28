### Added: an AI answer keeps who it was for and what it was made with

- Every new AI answer on a finding keeps the name of the person who asked, also after their account is deleted. When a person's data is erased, their name disappears from the answers as well.
- With `ai_triage:read` the API also says what the question was made with: version of the product, provider, model, the highest class of data that could be sent, and the kinds of value that were masked. When this cannot be stored, nothing is sent to the model.
- `GET /findings/{id}/ai-triage`, its history and a single result: new `settings`; `given_by.id` is absent when the account is gone. The history and a single result now have `given_by` too.
- Migrations: two empty columns and an index on the AI answers. No data is changed and the API need not stop.
- Docs: server/docs/specs/ai-answer-settings.md, server/docs/architecture/ai-triage.md, web/docs/ui/design-principles.md
