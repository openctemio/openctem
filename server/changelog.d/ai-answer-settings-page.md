### Added: a finding shows what its AI answer was made with

- Below the AI's answer, one closed line shows the version of the product, the provider and model, the most sensitive data that could be sent, and what was masked. It needs `ai_triage:read` and is there for answers given from this version on.
- The answer says "Automatic" when nobody asked, and names the automation that did to a reader who may open it. `GET /findings/{id}/ai-triage`, its history and a single result: new `automatic` and `rule`.
- After a newer try failed, the answer names the person it was given for, not the person of the newer try.
- On a phone, a value that does not fit beside its label stands under it and reads from the left, on every page with label and value rows.
- The explanations of the AI data classes say everything a class covers, not only what it adds.
- Docs: server/docs/specs/ai-answer-settings.md, server/docs/architecture/ai-triage.md, web/docs/ui-style-contract.md
