### Fixed: emerging threats no longer skip slow-committing feed events or miscount very large estates

- The alert planner waits up to 15 minutes (was 2) for a missing event id, so events written by a long KEV or EPSS sync under load are no longer skipped. A gap that never commits is still skipped after that, and the run log now counts and names the skipped ids.
- One alert holds up to 20,000 affected assets (was 5,000), confirmed and likely first, so host counts and growth stay right on large estates; an alert planned on the first 20,000 only is logged.
- Docs: server/docs/architecture/emerging-threat-alerts.md
