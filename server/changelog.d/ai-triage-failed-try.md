### Changed: A failed AI triage no longer hides the last answer

- The finding page and triage mode keep the last AI analysis while a newer one waits, runs or has failed.
- When the newest try failed, the page says that it was AI triage, when and why, with "Try again" next to it.
- "Try again" always asks the model, also when nothing changed since the last answer.
- **API:** `GET /api/v1/findings/{id}/ai-triage` has `last_answer` while the newest run is not completed.
- Docs: server/docs/architecture/ai-triage.md (Web UI)
