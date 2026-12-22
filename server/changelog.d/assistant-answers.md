### Added: ask the in-product assistant

- `POST /api/v1/assistant/conversations/{id}/messages` answers a question from the data the person can read, or from the product documentation, as a stream of server-sent events with links to the records used. `POST /conversations` starts a conversation, `GET /conversations/{id}` reopens one, `POST /conversations/{id}/cancel` stops the answer, `GET /assistant/status` says whether it can be asked.
- It reads with exactly the asking person's current access, checked again before every read, and changes nothing. An answer whose records the person can no longer open is hidden when the conversation is reopened.
- The organization's assistant settings, AI provider, masking policy and monthly AI budget apply. Off by default.
- Counts and lists follow the Findings page default (open, without compliance checks and, by the page's rule, informational ones), and the answer says when some were left out or when it covers only part of the data.
- A secret pasted into a question is masked before it is sent or stored. A question the AI provider fails does not count against the person's limit.
- The findings list tool takes an `informational` filter.
- Product questions are answered from the documentation built into the API, without network access.
- Offboarding a member deletes their assistant conversations.
- New audit action `assistant.question_asked`; new metrics `openctem_assistant_questions_total` and `openctem_assistant_unchecked_numbers_total`.
- A reverse proxy in front of the console must not buffer responses of type `text/event-stream`; the bundled gateway does not.
- Docs: server/docs/architecture/ai-assistant.md
