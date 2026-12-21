### Behaviour change: accepting a risk on a pentest finding is an exception request

- Setting a pentest campaign finding to `accepted` now records the organization's exception, as for any finding: a reason, a note and an end (the default end when none is given), under the organization's risk acceptance level. With the level off (the default) a lead or reviewer whose session holds `findings:approve` decides it alone; otherwise it waits for another lead, reviewer or admin under the approvals list. When the end passes the finding returns to `confirmed`.
- Only the campaign lead or a reviewer may ask, on a published open finding (`confirmed`, `in_progress`, `fix_applied`). A draft or a finding in review can no longer be set to `accepted`. The edit route and the shared approvals route refuse it for pentest findings.
- `PATCH /api/v1/pentest/findings/{id}/status` with `status: accepted` takes `closure_reason`, `justification` and `expires_at`, and answers with the request as `risk_acceptance`. The request and the decision are audited with the campaign.
- No migration.
- Docs: server/docs/architecture/pentest-remediation.md

### Added: pentest findings outside the campaign's scope are flagged

- A finding whose asset is outside the campaign's assets and asset groups is flagged, never refused: create and edit answer `warnings: ["outside_campaign_scope"]`, and the campaign findings list marks the row `outside_scope` for the team (never for a client). A campaign without assets or groups flags nothing.
- Docs: server/docs/architecture/pentest-remediation.md
