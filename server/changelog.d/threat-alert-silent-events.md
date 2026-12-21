### Fixed: emerging-threat alerts follow KEV removals, lower severity and lower EPSS at once

- New vulnerability events `kev_removed`, `severity_down` and `epss_dropped` re-plan the open alerts of the vulnerability within a minute, so an alert drops its KEV mark and lowers its score and level when the facts do. They never open an alert and never send a message; they appear in the alert's history.
- A CVE rejected by mistake and then published again emits `unrejected`, so the alerts its rejection closed reopen while hosts are affected.
- Migrations `20261221085456_vuln_events_silent_kinds` (the event kind check, replaced NOT VALID) and `20261221085457_vuln_events_silent_kinds_validate` (validated without blocking writes). No data changes; the API does not need to stop.
- Docs: server/docs/architecture/emerging-threat-alerts.md ("Silent events")
