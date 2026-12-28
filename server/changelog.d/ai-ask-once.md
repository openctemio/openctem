### Fixed: AI is not asked twice about a finding a large work has

- A press, several at once, a workflow, automatic triage and a second AI work
  leave out a finding that a running work is to ask about. A single press answers
  `status: "with_ai"` (with `work_id` for who may open the work); several answer
  `already_with_ai`. When that work stands still, the press says it is on hold.
- A work that starts or goes on leaves out, without paying, what another work
  has by then or what got an answer after it was made.
- Docs: server/docs/specs/ai-check-findings.md
