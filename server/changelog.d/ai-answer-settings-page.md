### Added: a finding shows what its AI answer was made with

- Below the AI's answer, one closed line shows the version of the product, the provider and model, the most sensitive data that could be sent, and what was masked. It needs `ai_triage:read` and is there for answers given from this version on.
- The answer says "Automatic" when nobody asked, and names the automation that did to a reader who may open it. `GET /findings/{id}/ai-triage`, its history and a single result: new `automatic` and `rule`.
- After a newer try failed, the answer names the person it was given for, not the person of the newer try.
- Docs: server/docs/specs/ai-answer-settings.md, server/docs/architecture/ai-triage.md
