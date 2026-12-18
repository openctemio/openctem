### Added: one place for every rule you can tighten

- Settings > Security overview lists "Rules you can tighten": every rule that
  blocks work and is off by default (approval levels, closing mode, retest
  closes, scan approval, review before inventory, custom templates, sensor
  results without a command, AI assistant scopes, API key lifetime and more),
  with the value in force, whether it is tightened, who last changed it and a
  link to its page.
- `GET /api/v1/organization/security-overview` adds `switches`. They do not
  change the security score.
- Docs: server/docs/architecture/security-overview.md
