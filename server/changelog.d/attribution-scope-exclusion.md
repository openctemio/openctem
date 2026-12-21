### Fixed: the asset page no longer offers a scan for an asset a scope exclusion covers

- `GET /api/v1/assets/{id}/attribution` answered `active_checks_allowed: true` and `scope_status: "in_scope"` for an asset an active scope exclusion covers, so the asset page offered "Scan now" and the scan then refused it. It now answers `scope_status: "excluded"`, `active_checks_blocked_by` and `blocked_code` `excluded`, and `active_checks_allowed: false`, matching the asset as a scan does (name, URL host, recorded addresses, addresses the name resolves to). A failed exclusion lookup answers not allowed. The response gains a value only; no field or request is added.
- Docs: server/docs/architecture/easm.md

### Fixed: a blocked run says its reason once

- The run sheet and the runs list showed a refused run's reason twice ("Every target is excluded by scope: Every target of this scan is excluded by scope; nothing to scan.") and then the code. The sheet now reads "Blocked: every target is excluded by your scope rules"; the server message follows only when it says more than the translated reason (steps, tools, counts), for every refusal code that has a translated reason, and the code stays in the details below. English and Vietnamese.
- Docs: none (wording of an existing message; no behaviour or request changes)
