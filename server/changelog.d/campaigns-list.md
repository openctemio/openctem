### Added: one list of campaigns of every kind

- `GET /api/v1/campaigns` lists Test (pentest) and Fix (remediation) campaigns together, newest first, with kind, type, stage, window, lead, progress and the caller's team role. Filters: `kind`, `type`, `stage`, `search`. Each kind keeps its own access rule: Test campaigns need `pentest:campaigns:read` and show only the caller's teams (administrators see all, a client sees no progress); Fix campaigns need `findings:remediation:read` and follow the caller's data scope. A kind whose module is off is left out.
- Docs: server/docs/architecture/campaigns.md
