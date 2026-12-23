### Added: what Tenable.sc is set to scan

- A Tenable.sc sync also reads the scan definitions, asset lists, repositories and scan zones the connector may see, when the connector supports it. `GET /api/v1/integrations/{id}/scope-objects` lists them (`integrations:read`). It authorizes no scan and changes no scope entry.
- What the API key cannot read is named per kind, and how many repositories it reads beyond the listed ones. A read that did not arrive completely changes nothing.
- The platform now asks a connector that supports it for host checks, the proof Tenable.sc findings need to close.
- Two new tables (migration `connector_source_scope`, additive; no downtime, no data change).
- Docs: server/docs/architecture/tenable-sc-connector.md
