### Added: organizations see what a platform administrator changed for them

- A change of an organization's limits, modules, monthly AI use, shared sensors or
  scan approval by a platform administrator is now in the organization's own
  audit log (`platform.setting_changed`): before, after, when and the reason. It
  says "Platform administrator" and never who.
- **Behaviour change:** the change is refused with 503 when that log cannot be
  written. The console says that the organization will see the reason and no
  longer fills in the earlier one. Reasons written before the upgrade are not
  shown.
- The entries about a suspension and the idle policy no longer hold the
  administrator's address, and the idle policy entry no longer their e-mail.
- `PUT` and `DELETE /api/v1/admin/tenants/{tenantId}/ai-budget` take an optional
  `reason`.
- Docs: server/docs/architecture/platform-console.md
