### Added: audit and incident finding sources; bounty report imports are bug_bounty findings

- Two finding sources for work people report: `audit` (an internal or external audit) and `incident` (the follow-up of a security incident). Like pentest, manual, bug bounty and red team findings, no scan, coverage claim, source retirement, suppression rule or VEX statement closes them. All lists of person-owned sources now read one definition (`FindingSource.IsPersonOwned`, `vulnerability.PersonOwnedSourcesSQL`).
- A bug-bounty report file (`bounty_report`, JSON or CSV) uploaded on `POST /api/v1/findings/imports` now makes `bug_bounty` findings with their report object instead of `external` ones. Reward and disclosure are kept only when the uploader holds `findings:triage`. Sensor, connector and CI reports never become `bug_bounty` this way.
- Migration `20261221090000_finding_sources_audit_incident`: widens `chk_findings_source` (NOT VALID, a superset, no table scan) and adds two catalog rows. No data changes; the API need not stop. Findings imported earlier keep their source.
- Docs: server/docs/architecture/bounty-reports.md, server/docs/architecture/database-notes.md
