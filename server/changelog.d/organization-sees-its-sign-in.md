### Added: an organization reads and disconnects its own sign-in

- Organization settings show each sign-in connection, its domains and how many members can sign in through it. Owners and administrators can read it; a client secret or certificate key is never returned.
- An owner can disconnect or remove a connection with their authenticator code, or their password when the account has no code. Sessions opened through it end and every owner is told.
- The last connection cannot be removed while the organization requires it, nor one that is an owner's only way to sign in.
- New API: `GET /api/v1/organization/settings/sso`, `GET .../connections/{connection_id}/removal`, `POST .../connections/{connection_id}/disconnect`. Browser sessions only for writes.
- Members who are not administrators no longer see the single sign-on note on the sign-in settings page.
- Docs: server/docs/specs/organization-sign-in-own-provider.md
