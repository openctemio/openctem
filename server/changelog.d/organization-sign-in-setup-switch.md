### Security: owners are told when their organization's sign-in changes

- Every active owner of an organization now gets a notice in the app and a mail when a sign-in
  connection is added, changed, turned on or off, or removed, whoever did it. An owner's decision
  on a change the platform administrator proposed is now also in the platform's audit log.
- The API has a new platform setting, `/api/v1/admin/settings/organization-setup`: whether
  organization owners may set up their own sign-in. It has no effect yet; the owners' settings
  come in a later release. An upgraded installation that has an organization keeps it off until a
  platform administrator answers.
- **Upgrade note:** the migration adds at most one row to `platform_settings`. The API does not
  need to stop.
- Docs: server/docs/architecture/sso-authentication.md
