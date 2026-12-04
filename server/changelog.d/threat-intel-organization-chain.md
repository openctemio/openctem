### Changed: threat intel routes check the organization membership on every request

- `/api/v1/threat-intel/*` (statistics, sync status, CVE enrichment, EPSS and KEV lookups) runs on the standard organization chain: an active membership, permissions refreshed on each request and the Threat Intel module gate. A member who was removed or suspended, or whose role lost `vulnerabilities:read`, is refused at once instead of when the access token expires. `GET /api/v1/threat-intel/freshness` (platform data, no organization data) stays readable by any signed-in user.
- The dashboard asks for the threat intel figures only while the Threat Intel module is on.
- Docs: server/docs/architecture/authorization-matrix.md (threat intel row)
