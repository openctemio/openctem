### Changed: A failed AI triage no longer hides the last answer

- The finding page and triage mode keep the last AI analysis while a newer one waits, runs or has failed.
- When the newest try failed, the page says that it was AI triage, when and why, with "Try again" next to it.
- "Try again" always asks the model, also when nothing changed since the last answer.
- An analysis without a severity, the reason for it or a summary is no result any more: it is asked for once more, then the triage has failed and says why. A severity is never filled in. Earlier results stay as they are.
- When most of the last answers of a model could not be used, the page says that another model is needed.
- **API:** `GET /api/v1/findings/{id}/ai-triage` has `last_answer` while the newest run is not completed.
- Docs: server/docs/architecture/ai-triage.md (Web UI)
