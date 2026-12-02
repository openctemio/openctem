### Added: keep a decision that needs a second look

- A finding whose decision (not a real issue, accepted risk, duplicate) is flagged for review now shows "Needs a second look" with the reasons in plain words, on the finding page and in the drawer.
- A person with `findings:approve` keeps the decision with a note ("Still not a real issue" or "Keep decision"): the flags clear, the decision stays, and the timeline and the audit log (`finding_approval.decision_kept`) record who and why. Before, a flag cleared only when the status changed.
- New routes: `GET /api/v1/findings/{id}/decision-reviews/` (`findings:read`) and `POST /api/v1/findings/{id}/decision-reviews/keep` (`findings:approve`). Both check the data scope (404). A delegated credential or an AI agent cannot keep a decision, and the person who asked for a decision a second person approved cannot keep it alone.
- No migration.
- Docs: server/docs/architecture/finding-status-lifecycle.md ("Keep the decision")
