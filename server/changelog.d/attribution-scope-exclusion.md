### Fixed: the asset page no longer offers a scan for an asset a scope exclusion covers

- `GET /api/v1/assets/{id}/attribution` answered `active_checks_allowed: true` and `scope_status: "in_scope"` for an asset an active scope exclusion covers, so the asset page offered "Scan now" and the scan then refused it. It now answers `scope_status: "excluded"`, `active_checks_blocked_by` and `blocked_code` `excluded`, and `active_checks_allowed: false`, matching the asset as a scan does (name, URL host, recorded addresses, addresses the name resolves to). A failed exclusion lookup answers not allowed. The response gains a value only; no field or request is added.
- Docs: server/docs/architecture/easm.md
