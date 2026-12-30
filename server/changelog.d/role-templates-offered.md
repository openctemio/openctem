### Changed: fewer role templates to choose from, each does what it says

- When you create a role or choose what a team may do, you now choose between ten templates, and Scan operator as an addition. Names and descriptions are in English and Vietnamese.
- Security lead (before: Vulnerability manager) does everything a Security analyst does, and can now open the assignment rules and run program cycles.
- Security analyst also plans remediation tasks and keeps threat intelligence, attacker profiles and leaked credentials current. It still does not run scans; add Scan operator for that.
- Tester (before: Validation engineer) also maintains checklists and attacker profiles. Application security engineer also triages exposures, updates findings in bulk and plans remediation tasks.
- Eight templates are no longer offered: Bug-bounty triager, Threat intelligence analyst, Detection engineer, Validation lead, CI integrator, Sensor operator, Remediation owner and Remediation lead. Roles and teams made from them stay as they are.
- Nothing changes by itself: a role or team made from a template that gained permissions shows that an update is available.
- API: `GET /api/v1/roles/templates`, a role's `template` and a team's presets carry `offered` and `replaced_by`; the catalog also has `group`. Using a template that is not offered for a new role or team answers 400 `ROLE_TEMPLATE_NOT_OFFERED`.
- Docs: server/docs/how-to/give-a-team-access.md
