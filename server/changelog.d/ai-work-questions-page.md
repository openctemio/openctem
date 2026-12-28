### Added: your questions to the AI on the AI work page

- **AI work** lists the findings you asked the AI about: what needs your look, what waits or works, and what is done. A row says the answer in words with its first reason, and "Keep it as it is" leaves the finding unchanged. Checks of many findings are in their own tab.
- A finding shows the AI's answer at the top of Overview, no longer in Details, to everybody who may open it. It names whose AI it is and who has looked at it; the reasons and the evidence open below.
- Asking for a false positive from an AI answer no longer copies the AI's text into the form. The person writes the reason.
- `GET /findings/ai-triage/requests` returns the answer (`verdict`) and its first reason (`reason`) with each entry.
- Docs: server/docs/specs/ai-question-results.md
